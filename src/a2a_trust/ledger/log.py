"""The append-only ledger: one lock, batched entries, signed Merkle blocks.

Callers write through a batch, which holds the lock::

    with ledger.batch() as b:
        pin = b.pin()          # state before the next entry
        b.add(spec)            # entry, and a block if one seals

Leaving the ``with`` block writes every record of the batch with one fsync
and only then commits the new state. Nothing may be sent or delivered before
that. If the block raises, nothing is written and the state is unchanged.

The running head chains every entry to the one before it. A block seals the
open entries under a Merkle root over their entry hashes, links to the previous
block, and the head restarts from the block hash.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any

from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.signing import Signer

from .merkle import ProofStep, merkle_proof, merkle_root
from .records import (
    ENVELOPE_KINDS,
    OUTGOING_KINDS,
    ZERO_PIN,
    Block,
    Entry,
    EntryKind,
    Envelope,
    Pin,
    RecordError,
    gap_id,
)
from .settings import LedgerSettings
from .store import LogStore

Clock = Callable[[], int]
"""Returns the current time in whole milliseconds."""

ENTRY_RECORD = "entry"
BLOCK_RECORD = "block"


class LedgerCorruptError(Exception):
    """Raised when the stored log does not form one valid chain."""


@dataclass(frozen=True)
class EntrySpec:
    """What a caller asks the ledger to record; the ledger adds index, time, chain and signature."""

    kind: EntryKind
    peer: ANSName
    conv: bytes | None
    seq: int
    obj_hash: bytes
    envelope: Envelope | None = None
    detail: str | None = None

    @classmethod
    def for_envelope(cls, kind: EntryKind, env: Envelope, detail: str | None = None) -> EntrySpec:
        """Record ``env``; the peer is its receiver for SEND and ACK, else its sender."""
        if kind not in ENVELOPE_KINDS:
            raise ValueError(f"{kind.value} entries store no envelope")
        peer = env.receiver if kind in OUTGOING_KINDS else env.sender
        return cls(kind, peer, env.conv, env.seq, env.obj_hash(), env, detail)

    @classmethod
    def gap(cls, kind: EntryKind, peer: ANSName, seq: int) -> EntrySpec:
        """Record a MISSING or CLOSED gap of ``peer``'s ``seq``."""
        if kind not in (EntryKind.MISSING, EntryKind.CLOSED):
            raise ValueError("gap entries are MISSING or CLOSED")
        return cls(kind, peer, None, seq, gap_id(peer, seq))

    @classmethod
    def timeout(
        cls, peer: ANSName, conv: bytes | None, seq: int, obj_hash: bytes, detail: str
    ) -> EntrySpec:
        """Record giving up on my message ``seq`` to ``peer``."""
        return cls(EntryKind.TIMEOUT, peer, conv, seq, obj_hash, None, detail)


@dataclass(frozen=True)
class _State:
    """Everything the ledger must remember between batches."""

    next_index: int = 0
    pin: Pin = ZERO_PIN
    height: int = 0
    open_hashes: tuple[bytes, ...] = ()
    open_first_index: int = 0
    open_since: int | None = None


class LedgerBatch:
    """Entries written together under the ledger lock, committed with one fsync."""

    def __init__(self, ledger: Ledger, state: _State) -> None:
        """Start from the ledger's committed state."""
        self._ledger = ledger
        self._state = state
        self.records: list[dict[str, Any]] = []
        self.entries: list[Entry] = []
        self.blocks: list[Block] = []

    @property
    def state(self) -> _State:
        """Return the state after the entries added so far."""
        return self._state

    def pin(self) -> Pin:
        """Return the ledger state before the next entry; a message carries it."""
        return self._state.pin

    def add(self, spec: EntrySpec) -> Entry:
        """Add one entry; seal a block if the open block is full."""
        s = self._state
        entry = Entry(
            index=s.next_index,
            kind=spec.kind,
            ts=self._ledger.clock(),
            peer=spec.peer,
            conv=spec.conv,
            seq=spec.seq,
            obj_hash=spec.obj_hash,
            envelope=spec.envelope,
            detail=spec.detail,
            state_before=s.pin,
        ).chained(self._ledger.signer)
        self.records.append({"t": ENTRY_RECORD, **entry.to_json()})
        self.entries.append(entry)
        self._state = replace(
            s,
            next_index=s.next_index + 1,
            pin=Pin(s.pin.block, entry.head_after),
            open_hashes=(*s.open_hashes, entry.entry_hash()),
            open_first_index=s.open_first_index if s.open_hashes else entry.index,
            open_since=s.open_since if s.open_hashes else entry.ts,
        )
        if len(self._state.open_hashes) >= self._ledger.settings.n_seal:
            self.seal()
        return entry

    def seal(self) -> Block | None:
        """Seal the open entries into a block; return ``None`` if none are open."""
        s = self._state
        if not s.open_hashes:
            return None
        block = Block(
            height=s.height + 1,
            prev_block=s.pin.block,
            root=merkle_root(list(s.open_hashes)),
            first_index=s.open_first_index,
            last_index=s.next_index - 1,
            last_head=s.pin.head,
            ts=self._ledger.clock(),
            signer=self._ledger.signer_cert,
        ).signed(self._ledger.signer)
        self.records.append({"t": BLOCK_RECORD, **block.to_json()})
        self.blocks.append(block)
        block_hash = block.block_hash()
        self._state = replace(
            s, pin=Pin(block_hash, block_hash), height=block.height, open_hashes=(), open_since=None
        )
        return block


class Ledger:
    """One agent's append-only log."""

    def __init__(
        self,
        store: LogStore,
        signer: Signer,
        signer_cert: CertFingerprint,
        settings: LedgerSettings,
        clock: Clock,
    ) -> None:
        """Open the log in ``store`` and rebuild its state from the stored records.

        Raises:
            LedgerCorruptError: If the stored records do not form one valid chain.
        """
        self._store = store
        self.signer = signer
        self.signer_cert = signer_cert
        self.settings = settings
        self.clock = clock
        self._lock = threading.Lock()
        self._state = _replay(store.read())

    @contextmanager
    def batch(self) -> Iterator[LedgerBatch]:
        """Hold the lock for one batch; write it with one fsync when the block exits."""
        with self._lock:
            batch = LedgerBatch(self, self._state)
            yield batch
            self._commit(batch)

    def pin(self) -> Pin:
        """Return the current ledger state."""
        with self._lock:
            return self._state.pin

    def seal(self) -> Block | None:
        """Seal the open entries now, if any."""
        with self.batch() as b:
            return b.seal()

    def seal_if_due(self) -> Block | None:
        """Seal if the oldest open entry is at least ``t_seal_ms`` old."""
        with self.batch() as b:
            since = b.state.open_since
            if since is not None and self.clock() - since >= self.settings.t_seal_ms:
                return b.seal()
            return None

    def rotate(self, signer: Signer, signer_cert: CertFingerprint) -> None:
        """Seal the open entries, then sign with a new key from now on.

        Every entry in a block is signed by the key of the block's ``signer``.
        """
        with self._lock:
            batch = LedgerBatch(self, self._state)
            batch.seal()
            self._commit(batch)
            self.signer, self.signer_cert = signer, signer_cert

    def _commit(self, batch: LedgerBatch) -> None:
        """Write a batch with one fsync, then adopt its state; the caller holds the lock."""
        if batch.records:
            self._store.append(batch.records)
            self._state = batch.state

    def records(self) -> list[dict[str, Any]]:
        """Return every stored record, in order."""
        return self._store.read()

    def proof(self, index: int) -> tuple[Block, tuple[ProofStep, ...]]:
        """Return the sealed block holding entry ``index`` and the Merkle proof for it.

        Raises:
            KeyError: If the entry is not in a sealed block.
        """
        leaves: list[bytes] = []
        for record in self.records():
            if record["t"] == ENTRY_RECORD:
                leaves.append(_entry(record).entry_hash())
            else:
                block = _block(record)
                if block.first_index <= index <= block.last_index:
                    return block, merkle_proof(leaves, index - block.first_index)
                leaves = []
        raise KeyError(f"entry {index} is not in a sealed block")


def entries_and_blocks(records: list[dict[str, Any]]) -> Iterator[Entry | Block]:
    """Parse stored records into entries and blocks, in order.

    Raises:
        LedgerCorruptError: If a record has an unknown type or cannot be parsed.
    """
    for number, record in enumerate(records):
        try:
            if record.get("t") == ENTRY_RECORD:
                yield _entry(record)
            elif record.get("t") == BLOCK_RECORD:
                yield _block(record)
            else:
                raise LedgerCorruptError(f"record {number} has an unknown type")
        except RecordError:
            raise LedgerCorruptError(f"record {number} cannot be parsed") from None


def _replay(records: list[dict[str, Any]]) -> _State:
    """Rebuild the ledger state from stored records, checking the whole structure.

    Raises:
        LedgerCorruptError: If an index, link, head, root or range does not match.
    """
    state = _State()
    for item in entries_and_blocks(records):
        if isinstance(item, Entry):
            state = _replay_entry(state, item)
        else:
            state = _replay_block(state, item)
    return state


def _replay_entry(state: _State, entry: Entry) -> _State:
    """Check one entry against the state before it and return the state after it."""
    if entry.index != state.next_index:
        raise LedgerCorruptError(f"entry {entry.index}: index gap or reorder")
    if entry.state_before != state.pin:
        raise LedgerCorruptError(f"entry {entry.index}: does not follow the state before it")
    if not entry.head_valid():
        raise LedgerCorruptError(f"entry {entry.index}: head does not match its content")
    return replace(
        state,
        next_index=entry.index + 1,
        pin=Pin(state.pin.block, entry.head_after),
        open_hashes=(*state.open_hashes, entry.entry_hash()),
        open_first_index=state.open_first_index if state.open_hashes else entry.index,
        open_since=state.open_since if state.open_hashes else entry.ts,
    )


def _replay_block(state: _State, block: Block) -> _State:
    """Check one block against the open entries and return the state after it."""
    if (
        not state.open_hashes
        or block.height != state.height + 1
        or block.prev_block != state.pin.block
        or block.first_index != state.open_first_index
        or block.last_index != state.next_index - 1
        or block.last_head != state.pin.head
        or block.root != merkle_root(list(state.open_hashes))
    ):
        raise LedgerCorruptError(f"block {block.height}: does not match its entries")
    block_hash = block.block_hash()
    return replace(
        state, pin=Pin(block_hash, block_hash), height=block.height, open_hashes=(), open_since=None
    )


def _entry(record: dict[str, Any]) -> Entry:
    """Parse a stored entry record."""
    return Entry.from_json({k: v for k, v in record.items() if k != "t"})


def _block(record: dict[str, Any]) -> Block:
    """Parse a stored block record."""
    return Block.from_json({k: v for k, v in record.items() if k != "t"})
