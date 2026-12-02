"""Per-peer protocol state for one agent: numbering, receipts and gaps.

Real messages to one peer are numbered 1, 2, 3 across all conversations, and
each names the hash of the one before (``prev``). Every envelope carries an ack
of what the agent holds from that peer: ``upto`` (nothing missing at or below
it), ``also`` (received above a gap) and ``missing`` (gaps open longer than the
reorder window; the first report of each is logged as MISSING).

The session does no I/O. Each call runs inside one ledger batch and returns
what the caller must do next. Peer state is copied before a call and adopted
only after the batch commits, so a failed call changes nothing.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field, replace
from enum import Enum

from a2a_trust.identity.certificates import VerifiedIdentity
from a2a_trust.identity.names import ANSName

from .log import Clock, EntrySpec, Ledger, LedgerBatch
from .records import (
    MAX_WINDOW,
    ZERO,
    Ack,
    AckPolicy,
    EntryKind,
    Envelope,
    EnvelopeKind,
    sha256,
)
from .settings import LedgerSettings


class RejectCode(Enum):
    """Why a received envelope was refused. Only EQUIVOCATION is logged, as evidence."""

    NOT_FOR_ME = "not_for_me"
    WRONG_IDENTITY = "wrong_identity"
    BAD_SIGNATURE = "bad_signature"
    PAYLOAD_MISMATCH = "payload_mismatch"
    STALE = "stale"
    TOO_FAR_AHEAD = "too_far_ahead"
    EQUIVOCATION = "equivocation"


class EnvelopeRejectedError(Exception):
    """Raised when a received envelope is refused; its payload must not reach the agent."""

    def __init__(self, code: RejectCode) -> None:
        """Store the code; the message is the code only."""
        super().__init__(code.value)
        self.code = code


class WindowFullError(Exception):
    """Raised when ``MAX_WINDOW`` messages to one peer are unacked; try again after acks arrive."""


@dataclass(frozen=True)
class Outgoing:
    """A sent message kept in memory until it is receipted, for resends."""

    envelope: Envelope
    payload: bytes
    first_sent_ms: int
    last_sent_ms: int


@dataclass(frozen=True)
class Received:
    """What the caller must do after a received envelope was logged."""

    envelope: Envelope
    deliver: bool
    """Pass the payload to the agent: a new real message."""
    ack_now: bool
    """Send an ack-only first: the sender asked for it, or this was a duplicate."""
    settled: tuple[int, ...]
    """My seqs to this peer that this envelope newly receipted."""
    resend: tuple[Outgoing, ...]
    """My messages the peer reported missing: transmit them again now."""


@dataclass
class _Peer:
    """Everything tracked for one peer, in both directions."""

    next_seq: int = 1
    last_sent: bytes = ZERO
    sent_hash: dict[int, bytes] = field(default_factory=dict)
    unacked: dict[int, Outgoing] = field(default_factory=dict)
    peer_upto: int = 0
    got: dict[int, bytes] = field(default_factory=dict)
    prev_claim: dict[int, bytes] = field(default_factory=dict)
    upto: int = 0
    gap_since: dict[int, int] = field(default_factory=dict)
    reported: set[int] = field(default_factory=set)
    owed_since: int | None = None

    def copy(self) -> _Peer:
        """Return a copy whose containers can change without touching this one."""
        return replace(
            self,
            sent_hash=dict(self.sent_hash),
            unacked=dict(self.unacked),
            got=dict(self.got),
            prev_claim=dict(self.prev_claim),
            gap_since=dict(self.gap_since),
            reported=set(self.reported),
        )


class Session:
    """The protocol state of one agent towards all its peers."""

    def __init__(self, me: ANSName, ledger: Ledger, settings: LedgerSettings, clock: Clock) -> None:
        """Track peers for ``me``, logging to ``ledger``."""
        self._me = me
        self._ledger = ledger
        self._settings = settings
        self._clock = clock
        self._peers: dict[ANSName, _Peer] = {}

    # ---------- sending ----------

    def send(
        self,
        peer: ANSName,
        conv: bytes | None,
        payload: bytes,
        ack_policy: AckPolicy = AckPolicy.PIGGYBACK,
    ) -> Envelope:
        """Log and return the signed envelope for a real message to ``peer``.

        Transmit it only after this returns: the entry is then on disk.

        Raises:
            WindowFullError: If ``MAX_WINDOW`` messages to ``peer`` are unacked.
        """
        p = self._peer(peer).copy()
        if p.next_seq > p.peer_upto + MAX_WINDOW:
            raise WindowFullError(f"{MAX_WINDOW} messages to this peer are unacked")
        now = self._clock()
        with self._ledger.batch() as b:
            ack = self._ack(b, peer, p, now)
            env = self._sign(
                EnvelopeKind.MSG,
                peer,
                conv,
                p.next_seq,
                p.last_sent,
                sha256(payload),
                ack,
                ack_policy,
                b,
            )
            b.add(EntrySpec.for_envelope(EntryKind.SEND, env))
        digest = env.obj_hash()
        p.sent_hash[env.seq] = digest
        p.unacked[env.seq] = Outgoing(env, payload, now, now)
        p.next_seq += 1
        p.last_sent = digest
        p.owed_since = None
        self._peers[peer] = p
        return env

    def ack_only(self, peer: ANSName) -> Envelope:
        """Log and return an ack-only envelope that carries my current receipt for ``peer``."""
        p = self._peer(peer).copy()
        with self._ledger.batch() as b:
            ack = self._ack(b, peer, p, self._clock())
            env = self._sign(
                EnvelopeKind.ACK_ONLY, peer, None, 0, ZERO, ZERO, ack, AckPolicy.PIGGYBACK, b
            )
            b.add(EntrySpec.for_envelope(EntryKind.ACK, env))
        p.owed_since = None
        self._peers[peer] = p
        return env

    def _sign(
        self,
        kind: EnvelopeKind,
        peer: ANSName,
        conv: bytes | None,
        seq: int,
        prev: bytes,
        payload_hash: bytes,
        ack: Ack,
        ack_policy: AckPolicy,
        b: LedgerBatch,
    ) -> Envelope:
        """Build and sign an envelope pinned to the state before its own entry."""
        return Envelope(
            kind=kind,
            sender=self._me,
            sender_cert=self._ledger.signer_cert,
            receiver=peer,
            conv=conv,
            seq=seq,
            prev=prev,
            payload_hash=payload_hash,
            ack=ack,
            abandoned=(),
            ack_policy=ack_policy,
            pin=b.pin(),
        ).signed(self._ledger.signer)

    def _ack(self, b: LedgerBatch, peer: ANSName, p: _Peer, now: int) -> Ack:
        """Build my ack for ``peer``; log the first report of each overdue gap as MISSING."""
        also = tuple((s, p.got[s]) for s in sorted(p.got) if s > p.upto)
        window = self._settings.reorder_window_ms
        missing = tuple(s for s in sorted(p.gap_since) if now - p.gap_since[s] >= window)
        for s in missing:
            if s not in p.reported:
                b.add(EntrySpec.gap(EntryKind.MISSING, peer, s))
                p.reported.add(s)
        return Ack(p.upto, p.got.get(p.upto, ZERO), also, missing)

    # ---------- receiving ----------

    def receive(self, env: Envelope, payload: bytes, sender: VerifiedIdentity) -> Received:
        """Check, log and apply an envelope from ``sender``, whose certificate is already verified.

        Raises:
            EnvelopeRejectedError: If the envelope is refused. Nothing is logged,
                except the evidence entry for EQUIVOCATION.
        """
        self._check(env, payload, sender)
        p = self._peer(env.sender).copy()
        now = self._clock()
        digest = env.obj_hash()
        if env.kind is EnvelopeKind.MSG:
            self._check_seq(p, env.seq)
            known = p.got.get(env.seq)
            if known is not None and hmac.compare_digest(known, digest):
                return self._duplicate(env, p, now)
            if known is not None:
                self._log_evidence(env)
                raise EnvelopeRejectedError(RejectCode.EQUIVOCATION)
        with self._ledger.batch() as b:
            if env.kind is EnvelopeKind.MSG and not _chain_fits(p, env, digest):
                b.add(EntrySpec.for_envelope(EntryKind.ANOMALY, env, "prev_mismatch"))
            b.add(EntrySpec.for_envelope(EntryKind.RECV, env))
            settled, resend, valid = self._settle(p, env.ack)
            if not valid:
                b.add(EntrySpec.for_envelope(EntryKind.ANOMALY, env, "unknown_ack"))
        is_msg = env.kind is EnvelopeKind.MSG
        if is_msg:
            self._mark_received(p, env, digest, now)
            p.owed_since = p.owed_since if p.owed_since is not None else now
        self._peers[env.sender] = p
        ack_now = is_msg and env.ack_policy is AckPolicy.IMMEDIATE
        return Received(env, is_msg, ack_now, settled, resend)

    def _check(self, env: Envelope, payload: bytes, sender: VerifiedIdentity) -> None:
        """Run the checks that need no ledger; raise before anything is logged."""
        if env.receiver != self._me:
            raise EnvelopeRejectedError(RejectCode.NOT_FOR_ME)
        if env.sender != sender.ans_name or env.sender_cert != sender.fingerprint:
            raise EnvelopeRejectedError(RejectCode.WRONG_IDENTITY)
        if not env.signature_valid(sender.public_key):
            raise EnvelopeRejectedError(RejectCode.BAD_SIGNATURE)
        if env.kind is EnvelopeKind.MSG:
            payload_ok = hmac.compare_digest(sha256(payload), env.payload_hash)
        else:
            payload_ok = payload == b""
        if not payload_ok:
            raise EnvelopeRejectedError(RejectCode.PAYLOAD_MISMATCH)

    def _check_seq(self, p: _Peer, seq: int) -> None:
        """Refuse a seq below the kept history (a replay) or beyond the window."""
        if seq <= p.upto - MAX_WINDOW:
            raise EnvelopeRejectedError(RejectCode.STALE)
        if seq > p.upto + MAX_WINDOW:
            raise EnvelopeRejectedError(RejectCode.TOO_FAR_AHEAD)

    def _duplicate(self, env: Envelope, p: _Peer, now: int) -> Received:
        """Handle a resend of a message already logged: no entry, no delivery, a fresh receipt."""
        p.owed_since = p.owed_since if p.owed_since is not None else now
        self._peers[env.sender] = p
        return Received(env, deliver=False, ack_now=True, settled=(), resend=())

    def _log_evidence(self, env: Envelope) -> None:
        """Log a second envelope for one seq: with the first, it proves the sender equivocated."""
        with self._ledger.batch() as b:
            b.add(EntrySpec.for_envelope(EntryKind.EQUIVOCATION, env))

    def _settle(self, p: _Peer, ack: Ack) -> tuple[tuple[int, ...], tuple[Outgoing, ...], bool]:
        """Apply the peer's ack to my unacked messages.

        Returns the newly settled seqs, the messages to resend, and whether every
        claim names a message I really sent. A bad claim settles nothing.
        """
        floor = p.peer_upto - MAX_WINDOW
        claims = [*ack.also, *([(ack.upto, ack.upto_hash)] if ack.upto else [])]
        for seq, digest in claims:
            if seq <= floor:
                continue
            sent = p.sent_hash.get(seq)
            if sent is None or not hmac.compare_digest(sent, digest):
                return (), (), False
        also = {seq for seq, _ in ack.also}
        settled = tuple(sorted(s for s in p.unacked if s <= ack.upto or s in also))
        for seq in settled:
            del p.unacked[seq]
        p.peer_upto = max(p.peer_upto, ack.upto)
        for seq in [s for s in p.sent_hash if s < p.peer_upto - MAX_WINDOW]:
            del p.sent_hash[seq]
        resend = tuple(p.unacked[s] for s in ack.missing if s in p.unacked)
        return settled, resend, True

    def _mark_received(self, p: _Peer, env: Envelope, digest: bytes, now: int) -> None:
        """Record a new message, move the gap-free point, and start windows for new gaps."""
        p.got[env.seq] = digest
        p.prev_claim[env.seq] = env.prev
        p.gap_since.pop(env.seq, None)
        p.reported.discard(env.seq)
        while p.upto + 1 in p.got:
            p.upto += 1
        for seq in range(p.upto + 1, env.seq):
            if seq not in p.got:
                p.gap_since.setdefault(seq, now)
        for seq in [s for s in p.got if s < p.upto - MAX_WINDOW]:
            del p.got[seq]
            p.prev_claim.pop(seq, None)

    def _peer(self, name: ANSName) -> _Peer:
        """Return the committed state for ``name``, or a fresh one."""
        return self._peers.get(name) or _Peer()


def _chain_fits(p: _Peer, env: Envelope, digest: bytes) -> bool:
    """Return whether ``prev`` links to the neighbours I already hold."""
    before = p.got.get(env.seq - 1)
    if before is not None and not hmac.compare_digest(before, env.prev):
        return False
    claim = p.prev_claim.get(env.seq + 1)
    return claim is None or hmac.compare_digest(claim, digest)
