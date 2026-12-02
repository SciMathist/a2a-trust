"""Audit one agent's ledger against its certificates and the envelopes its peers hold.

The auditor checks, and reports every problem it finds:

* the chain: indexes, links, heads, Merkle roots, and entry and block signatures,
  each checked with the key of the certificate the block names;
* pins: every envelope a peer holds from the agent is in the log, with the same
  state before it;
* numbering: to each peer, the agent's messages are 1, 2, 3 with no gap, no
  repeat and an unbroken ``prev`` chain, and no seq was used twice;
* receipts: every message the agent sent is receipted by a valid peer ack, or
  the log shows a TIMEOUT for it (a note, not a problem);
* the agent's own acks: they never claim a message it did not log, never pass a
  gap it did not close, and every gap is either filled, reported or closed on
  the peer's word.

Run it on a quiet log: a message still in flight, or a gap younger than the
reorder window, shows up as a finding.
"""

from __future__ import annotations

import hmac
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from a2a_trust.identity.certificates import VerifiedIdentity
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName

from .log import ENTRY_RECORD
from .merkle import merkle_root
from .records import (
    ZERO,
    ZERO_PIN,
    Block,
    Entry,
    EntryKind,
    Envelope,
    EnvelopeKind,
    Pin,
    RecordError,
)


class FindingCode(Enum):
    """What the auditor found. The values are stable, loggable codes."""

    UNPARSEABLE = "unparseable"
    INDEX_GAP = "index_gap"
    STATE_MISMATCH = "state_mismatch"
    HEAD_MISMATCH = "head_mismatch"
    BAD_ENTRY_SIGNATURE = "bad_entry_signature"
    BLOCK_MISMATCH = "block_mismatch"
    BAD_BLOCK_SIGNATURE = "bad_block_signature"
    UNKNOWN_SIGNER = "unknown_signer"
    BAD_HELD_SIGNATURE = "bad_held_signature"
    HELD_NOT_IN_LOG = "held_not_in_log"
    PIN_MISMATCH = "pin_mismatch"
    EQUIVOCATION = "equivocation"
    SEQ_SKIPPED = "seq_skipped"
    SEQ_REUSED = "seq_reused"
    PREV_BROKEN = "prev_broken"
    BAD_RECEIPT_SIGNATURE = "bad_receipt_signature"
    ACK_FOR_UNSENT = "ack_for_unsent"
    NO_RECEIPT = "no_receipt"
    ACKED_UNLOGGED = "acked_unlogged"
    GAP_UNREPORTED = "gap_unreported"
    CLOSED_NOT_ABANDONED = "closed_not_abandoned"
    TIMED_OUT = "timed_out"


@dataclass(frozen=True)
class Finding:
    """One finding and where it is."""

    code: FindingCode
    where: str


@dataclass(frozen=True)
class AuditReport:
    """The result of an audit."""

    problems: tuple[Finding, ...]
    """Broken rules: evidence of tampering, cheating or a bug."""
    notes: tuple[Finding, ...]
    """Expected outcomes worth knowing, such as messages that timed out."""

    @property
    def clean(self) -> bool:
        """Return whether the audit found no problems."""
        return not self.problems


def audit(
    agent: ANSName,
    records: Sequence[Mapping[str, Any]],
    held: Iterable[Envelope],
    identities: Mapping[CertFingerprint, VerifiedIdentity],
) -> AuditReport:
    """Audit ``agent``'s log ``records``.

    Args:
        agent: The agent whose log this is.
        records: The stored log records, in order.
        held: Envelopes from ``agent`` that its peers hold, with their pins.
        identities: Every verified certificate involved, the agent's and its peers',
            keyed by fingerprint.
    """
    audit_run = _Audit(agent, identities)
    entries = audit_run.check_chain(records)
    if entries is not None:
        audit_run.check_pins(entries, held)
        audit_run.check_numbering(entries)
        audit_run.check_receipts(entries)
        audit_run.check_own_acks(entries)
    return AuditReport(tuple(audit_run.problems), tuple(audit_run.notes))


class _Audit:
    """The state of one audit run."""

    def __init__(self, agent: ANSName, identities: Mapping[CertFingerprint, VerifiedIdentity]):
        """Start with no findings."""
        self.agent = agent
        self.identities = identities
        self.problems: list[Finding] = []
        self.notes: list[Finding] = []

    def problem(self, code: FindingCode, where: str) -> None:
        """Record a problem."""
        self.problems.append(Finding(code, where))

    # ---------- a) chain ----------

    def check_chain(self, records: Sequence[Mapping[str, Any]]) -> list[Entry] | None:
        """Replay the chain; return the entries, or ``None`` if a record cannot be parsed."""
        parsed = _parse(records)
        if parsed is None:
            self.problem(FindingCode.UNPARSEABLE, "log")
            return None
        entries: list[Entry] = []
        pin, next_index, height = ZERO_PIN, 0, 0
        open_entries: list[Entry] = []
        for item in parsed:
            if isinstance(item, Entry):
                self._check_entry(item, pin, next_index)
                pin, next_index = Pin(pin.block, item.head_after), item.index + 1
                open_entries.append(item)
                entries.append(item)
            else:
                self._check_block(item, open_entries, pin, height)
                pin, height, open_entries = (
                    Pin(item.block_hash(), item.block_hash()),
                    item.height,
                    [],
                )
        self._check_open_signatures(open_entries)
        return entries

    def _check_entry(self, entry: Entry, pin: Pin, next_index: int) -> None:
        """Check one entry's place in the chain."""
        where = f"entry {entry.index}"
        if entry.index != next_index:
            self.problem(FindingCode.INDEX_GAP, where)
        if entry.state_before != pin:
            self.problem(FindingCode.STATE_MISMATCH, where)
        if not entry.head_valid():
            self.problem(FindingCode.HEAD_MISMATCH, where)

    def _check_block(self, block: Block, entries: list[Entry], pin: Pin, height: int) -> None:
        """Check a block against the entries it seals, and every signature in it."""
        where = f"block {block.height}"
        if (
            not entries
            or block.height != height + 1
            or block.prev_block != pin.block
            or block.first_index != entries[0].index
            or block.last_index != entries[-1].index
            or block.last_head != pin.head
            or block.root != merkle_root([e.entry_hash() for e in entries])
        ):
            self.problem(FindingCode.BLOCK_MISMATCH, where)
        identity = self._own_identity(block.signer)
        if identity is None:
            self.problem(FindingCode.UNKNOWN_SIGNER, where)
            return
        if not block.signature_valid(identity.public_key):
            self.problem(FindingCode.BAD_BLOCK_SIGNATURE, where)
        for entry in entries:
            if not entry.signature_valid(identity.public_key):
                self.problem(FindingCode.BAD_ENTRY_SIGNATURE, f"entry {entry.index}")

    def _check_open_signatures(self, entries: list[Entry]) -> None:
        """Check unsealed entries against any of the agent's certificates."""
        keys = [i.public_key for i in self.identities.values() if i.ans_name == self.agent]
        for entry in entries:
            if not any(entry.signature_valid(key) for key in keys):
                self.problem(FindingCode.BAD_ENTRY_SIGNATURE, f"entry {entry.index}")

    def _own_identity(self, fingerprint: CertFingerprint) -> VerifiedIdentity | None:
        """Return the agent's identity for ``fingerprint``, or ``None``."""
        identity = self.identities.get(fingerprint)
        return identity if identity is not None and identity.ans_name == self.agent else None

    # ---------- b) pins ----------

    def check_pins(self, entries: list[Entry], held: Iterable[Envelope]) -> None:
        """Every envelope a peer holds must be in the log, with the same state and seq."""
        by_hash = {e.obj_hash: e for e in entries if e.kind in (EntryKind.SEND, EntryKind.ACK)}
        by_seq: dict[tuple[ANSName, int], bytes] = {}
        for env in held:
            digest = env.obj_hash()
            where = f"held envelope to {env.receiver}, seq {env.seq}"
            identity = self._own_identity(env.sender_cert)
            if env.sender != self.agent or identity is None:
                self.problem(FindingCode.UNKNOWN_SIGNER, where)
                continue
            if not env.signature_valid(identity.public_key):
                self.problem(FindingCode.BAD_HELD_SIGNATURE, where)
                continue
            if env.kind is EnvelopeKind.MSG:
                first = by_seq.setdefault((env.receiver, env.seq), digest)
                if not hmac.compare_digest(first, digest):
                    self.problem(FindingCode.EQUIVOCATION, where)
            entry = by_hash.get(digest)
            if entry is None:
                self.problem(FindingCode.HELD_NOT_IN_LOG, where)
            elif entry.state_before != env.pin:
                self.problem(FindingCode.PIN_MISMATCH, where)

    # ---------- c) numbering ----------

    def check_numbering(self, entries: list[Entry]) -> None:
        """To each peer, my messages are 1, 2, 3 with no gap or repeat and an unbroken chain."""
        last: dict[ANSName, tuple[int, bytes]] = {}
        for entry in entries:
            if entry.kind is not EntryKind.SEND or entry.envelope is None:
                continue
            seq, prev = entry.envelope.seq, entry.envelope.prev
            before_seq, before_hash = last.get(entry.peer, (0, ZERO))
            where = f"entry {entry.index}"
            if seq <= before_seq:
                self.problem(FindingCode.SEQ_REUSED, where)
                continue
            if seq != before_seq + 1:
                self.problem(FindingCode.SEQ_SKIPPED, where)
            elif not hmac.compare_digest(prev, before_hash):
                self.problem(FindingCode.PREV_BROKEN, where)
            last[entry.peer] = (seq, entry.obj_hash)

    # ---------- d) receipts ----------

    def check_receipts(self, entries: list[Entry]) -> None:
        """Each SEND is receipted by a valid peer ack, or timed out."""
        sent = _sent(entries)
        gave_up = _seqs(entries, EntryKind.TIMEOUT)
        covered: set[bytes] = set()
        for entry in entries:
            env = entry.envelope
            if entry.kind is not EntryKind.RECV or env is None:
                continue
            if not self._peer_signed(env):
                self.problem(FindingCode.BAD_RECEIPT_SIGNATURE, f"entry {entry.index}")
                continue
            mine, mine_gave_up = sent.get(env.sender, {}), gave_up.get(env.sender, set())
            claims = [*env.ack.also, *([(env.ack.upto, env.ack.upto_hash)] if env.ack.upto else [])]
            if any(mine.get(s) != h and not (s in mine_gave_up and h == ZERO) for s, h in claims):
                self.problem(FindingCode.ACK_FOR_UNSENT, f"entry {entry.index}")
                continue
            covered |= {
                mine[s] for s in range(1, env.ack.upto + 1) if s in mine and s not in mine_gave_up
            }
            covered |= {h for _, h in claims if h != ZERO}
        timed_out = {e.obj_hash for e in entries if e.kind is EntryKind.TIMEOUT}
        for entry in entries:
            if entry.kind is EntryKind.SEND and entry.obj_hash not in covered:
                finding = Finding(
                    FindingCode.TIMED_OUT
                    if entry.obj_hash in timed_out
                    else FindingCode.NO_RECEIPT,
                    f"entry {entry.index}",
                )
                (self.notes if entry.obj_hash in timed_out else self.problems).append(finding)

    def _peer_signed(self, env: Envelope) -> bool:
        """Return whether ``env`` is signed by the peer certificate it names."""
        identity = self.identities.get(env.sender_cert)
        return (
            identity is not None
            and identity.ans_name == env.sender
            and env.signature_valid(identity.public_key)
        )

    # ---------- e) my own acks ----------

    def check_own_acks(self, entries: list[Entry]) -> None:
        """My acks never claim more than I logged, and every gap is filled, reported or closed."""
        got = _received(entries)
        closed = _seqs(entries, EntryKind.CLOSED)
        reported = _seqs(entries, EntryKind.MISSING)
        abandoned_by: dict[ANSName, set[int]] = {}
        for entry in entries:
            env = entry.envelope
            if entry.kind is EntryKind.RECV and env is not None:
                abandoned_by.setdefault(env.sender, set()).update(env.abandoned)
            if entry.kind in (EntryKind.SEND, EntryKind.ACK) and env is not None:
                self._check_one_ack(entry, got.get(entry.peer, {}), closed.get(entry.peer, set()))
        for peer, seqs in got.items():
            done = seqs.keys() | reported.get(peer, set()) | closed.get(peer, set())
            for seq in range(1, max(seqs)):
                if seq not in done:
                    self.problem(FindingCode.GAP_UNREPORTED, f"peer {peer}, seq {seq}")
        for peer, seqs in closed.items():
            for seq in sorted(seqs - abandoned_by.get(peer, set())):
                self.problem(FindingCode.CLOSED_NOT_ABANDONED, f"peer {peer}, seq {seq}")

    def _check_one_ack(self, entry: Entry, got: dict[int, bytes], shut: set[int]) -> None:
        """Check one ack I sent against what I had logged."""
        ack = entry.envelope.ack if entry.envelope is not None else None
        if ack is None:
            return
        expected_upto = got.get(ack.upto, ZERO)
        if (
            any(s not in got and s not in shut for s in range(1, ack.upto + 1))
            or expected_upto != ack.upto_hash
            or any(got.get(s) != h for s, h in ack.also)
        ):
            self.problem(FindingCode.ACKED_UNLOGGED, f"entry {entry.index}")


def _parse(records: Sequence[Mapping[str, Any]]) -> list[Entry | Block] | None:
    """Parse stored records; return ``None`` if any cannot be parsed."""
    out: list[Entry | Block] = []
    try:
        for record in records:
            body = {k: v for k, v in record.items() if k != "t"}
            out.append(
                Entry.from_json(body) if record.get("t") == ENTRY_RECORD else Block.from_json(body)
            )
    except (RecordError, KeyError, TypeError):
        return None
    return out


def _sent(entries: list[Entry]) -> dict[ANSName, dict[int, bytes]]:
    """Return my SENT message hashes by peer and seq."""
    out: dict[ANSName, dict[int, bytes]] = {}
    for entry in entries:
        if entry.kind is EntryKind.SEND:
            out.setdefault(entry.peer, {})[entry.seq] = entry.obj_hash
    return out


def _received(entries: list[Entry]) -> dict[ANSName, dict[int, bytes]]:
    """Return received message hashes by peer and seq."""
    out: dict[ANSName, dict[int, bytes]] = {}
    for entry in entries:
        env = entry.envelope
        if entry.kind is EntryKind.RECV and env is not None and env.kind is EnvelopeKind.MSG:
            out.setdefault(entry.peer, {})[entry.seq] = entry.obj_hash
    return out


def _seqs(entries: list[Entry], kind: EntryKind) -> dict[ANSName, set[int]]:
    """Return the seqs of entries of ``kind``, by peer."""
    out: dict[ANSName, set[int]] = {}
    for entry in entries:
        if entry.kind is kind:
            out.setdefault(entry.peer, set()).add(entry.seq)
    return out
