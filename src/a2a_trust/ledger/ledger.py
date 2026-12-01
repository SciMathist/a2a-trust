"""3 The ledger.

One writer at a time. The running head chains every entry to the one before
it. After a seal, the head restarts from the block hash. Entries and blocks
share one append-only JSON-lines file, and every line is fsynced before
append() returns.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from .merkle import Proof, merkle_proof, merkle_root
from .records import Block, Entry, EntryKind, Envelope, Pin
from .settings import ZERO, LedgerSettings, Signer


class LedgerCorrupt(Exception):
    pass


def read_records(path: Path) -> list[dict[str, Any]]:
    """Every line of a log file, in order."""
    if not path.exists():
        return []
    out = []
    with path.open("r", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise LedgerCorrupt(f"{path}:{n}: {e}") from e
    return out


class Ledger:
    def __init__(
        self,
        path: Path,
        signer: Signer,
        settings: LedgerSettings | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path)
        self.signer = signer
        self.settings = settings or LedgerSettings()
        self.clock = clock
        self._lock = threading.Lock()

        self._index = 0
        self._head = ZERO
        self._last_block = ZERO
        self._height = 0
        self._open: list[Entry] = []
        self._open_since: float | None = None

        self._replay_existing()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("ab")

    # -- state -----------------------------------------------------------

    def pin(self) -> Pin:
        with self._lock:
            return Pin(block=self._last_block, head=self._head)

    @property
    def index(self) -> int:
        return self._index

    @property
    def open_count(self) -> int:
        return len(self._open)

    # -- writing ---------------------------------------------------------

    def append(
        self,
        kind: EntryKind,
        peer: str,
        conv: str,
        *,
        envelope: Envelope | None = None,
        make_envelope: Callable[[Pin], Envelope] | None = None,
        detail: dict[str, Any] | None = None,
    ) -> Entry:
        """Write one entry under the lock and return it once it is on disk.

        For a SEND, pass `make_envelope`: it is called under the lock with the
        pin from before this entry, so the pin, the log order and the
        envelope's own entry can never disagree.
        """
        with self._lock:
            if make_envelope is not None:
                envelope = make_envelope(Pin(self._last_block, self._head))
            entry = Entry(
                index=self._index + 1,
                kind=kind,
                ts=self.clock(),
                peer=peer,
                conv=conv,
                prev=self._head,
                env_hash=envelope.hash() if envelope else None,
                envelope=envelope.to_dict() if envelope else None,
                detail=detail,
            ).with_head()
            self._write(entry.to_record())
            self._index = entry.index
            self._head = entry.head
            if not self._open:
                self._open_since = entry.ts
            self._open.append(entry)
            if len(self._open) >= self.settings.n_seal:
                self._seal_locked()
            return entry

    def seal(self) -> Block | None:
        with self._lock:
            return self._seal_locked() if self._open else None

    def seal_if_due(self) -> Block | None:
        with self._lock:
            if self._open and self._open_since is not None:
                if self.clock() - self._open_since >= self.settings.t_seal:
                    return self._seal_locked()
        return None

    def _seal_locked(self) -> Block:
        block = Block(
            height=self._height + 1,
            prev_block=self._last_block,
            root=merkle_root([bytes.fromhex(e.head) for e in self._open]).hex(),
            first_index=self._open[0].index,
            last_index=self._open[-1].index,
            ts=self.clock(),
            signer_key=self.signer.public_hex,
        ).signed(self.signer)
        self._write(block.to_record())
        self._height = block.height
        self._last_block = block.hash()
        self._head = self._last_block  # the chain restarts from the block
        self._open = []
        self._open_since = None
        return block

    def _write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        self._file.write(line.encode("utf-8"))
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self) -> None:
        with self._lock:
            if not self._file.closed:
                self._file.close()

    # -- reading ---------------------------------------------------------

    def records(self) -> list[dict[str, Any]]:
        return read_records(self.path)

    def entries(self) -> Iterator[Entry]:
        for r in self.records():
            if r.get("t") == "entry":
                yield Entry.from_record(r)

    def proof(self, index: int) -> tuple[Block, Proof]:
        """Merkle proof that entry `index` is in its sealed block."""
        open_entries: list[Entry] = []
        for r in self.records():
            if r.get("t") == "entry":
                open_entries.append(Entry.from_record(r))
            elif r.get("t") == "block":
                block = Block.from_record(r)
                if block.first_index <= index <= block.last_index:
                    leaves = [bytes.fromhex(e.head) for e in open_entries]
                    return block, merkle_proof(leaves, index - block.first_index)
                open_entries = []
        raise KeyError(f"entry {index} is not in a sealed block")

    # -- startup ---------------------------------------------------------

    def _replay_existing(self) -> None:
        """Rebuild state from disk, refusing to extend a broken chain."""
        for r in read_records(self.path):
            if r.get("t") == "entry":
                e = Entry.from_record(r)
                if e.index != self._index + 1 or e.prev != self._head or not e.head_valid():
                    raise LedgerCorrupt(f"chain breaks at entry {e.index}")
                self._index, self._head = e.index, e.head
                if not self._open:
                    self._open_since = e.ts
                self._open.append(e)
            elif r.get("t") == "block":
                b = Block.from_record(r)
                leaves = [bytes.fromhex(e.head) for e in self._open]
                if (
                    b.prev_block != self._last_block
                    or not leaves
                    or b.root != merkle_root(leaves).hex()
                    or b.hash() != r.get("hash")
                ):
                    raise LedgerCorrupt(f"block {b.height} does not match its entries")
                self._height, self._last_block = b.height, b.hash()
                self._head = self._last_block
                self._open, self._open_since = [], None
            else:
                raise LedgerCorrupt(f"unknown record type {r.get('t')!r}")
