"""Ledger records: envelopes and their acks, log entries, and sealed blocks.

All records are frozen value types. ``to_json`` returns a canonical-JSON-ready
dict; ``from_json`` parses untrusted input strictly (exact keys, bounded
integers and lists, lower-case hex, names and fingerprints checked by the
identity parsers). Payloads never appear here, only their hashes.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from a2a_trust.identity.fingerprint import CertFingerprint, InvalidFingerprintError
from a2a_trust.identity.names import ANSName, InvalidANSNameError
from a2a_trust.identity.signing import SIGNATURE_LENGTH, Purpose, Signer, verify_signature

from .codec import MAX_SAFE_INT, CodecError, canonical, decode_header, encode_header

PROTOCOL_VERSION = 1
HASH_BYTES = 32
ZERO = bytes(HASH_BYTES)
MAX_WINDOW = 32
"""Most seqs one ack or abandon list may name; also the sender's window per peer."""

_HEX_RE = re.compile(r"[0-9a-f]*", re.ASCII)
_DETAIL_RE = re.compile(r"[a-z_]{1,32}", re.ASCII)


class RecordError(ValueError):
    """Raised when a record is malformed or breaks a protocol rule."""


class EnvelopeKind(Enum):
    """A real message, or an ack-only message that carries only a receipt."""

    MSG = "msg"
    ACK_ONLY = "ack-only"


class AckPolicy(Enum):
    """When the receiver must send its receipt."""

    PIGGYBACK = "piggyback"
    IMMEDIATE = "immediate"


class EntryKind(Enum):
    """What one log entry records."""

    SEND = "SEND"
    ACK = "ACK"
    RECV = "RECV"
    TIMEOUT = "TIMEOUT"
    MISSING = "MISSING"
    CLOSED = "CLOSED"
    ANOMALY = "ANOMALY"
    EQUIVOCATION = "EQUIVOCATION"


ENVELOPE_KINDS = frozenset(
    {EntryKind.SEND, EntryKind.ACK, EntryKind.RECV, EntryKind.ANOMALY, EntryKind.EQUIVOCATION}
)
"""Entry kinds that store the envelope they are about (hashes and signature only)."""
OUTGOING_KINDS = frozenset({EntryKind.SEND, EntryKind.ACK})
GAP_KINDS = frozenset({EntryKind.MISSING, EntryKind.CLOSED})


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def gap_id(peer: ANSName, seq: int) -> bytes:
    """Name one gap (a peer's missing or closed seq) for a MISSING or CLOSED entry."""
    return sha256(str(peer).encode("ascii") + seq.to_bytes(8, "big"))


@dataclass(frozen=True)
class Pin:
    """A ledger state: the last block hash and the running head."""

    block: bytes
    head: bytes

    def __post_init__(self) -> None:
        """Check both hashes are 32 bytes."""
        _require_hash(self.block)
        _require_hash(self.head)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"block": self.block.hex(), "head": self.head.hex()}

    @classmethod
    def from_json(cls, value: Any) -> Pin:
        """Parse an untrusted pin.

        Raises:
            RecordError: If the value is malformed.
        """
        d = _obj(value, {"block", "head"})
        return cls(_hash(d["block"]), _hash(d["head"]))


@dataclass(frozen=True)
class Ack:
    """A receipt and gap report for every message from one peer.

    ``upto`` is the highest seq such that every message ``1..upto`` arrived or was
    abandoned by the peer. ``also`` lists messages that arrived above a gap, and
    ``missing`` lists gaps open longer than the reorder window.
    """

    upto: int = 0
    upto_hash: bytes = ZERO
    also: tuple[tuple[int, bytes], ...] = ()
    missing: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        """Check the bounds and that ``also`` and ``missing`` sit above ``upto``.

        Raises:
            RecordError: If a rule is broken.
        """
        _require_seq(self.upto, minimum=0)
        _require_hash(self.upto_hash)
        if self.upto == 0 and self.upto_hash != ZERO:
            raise RecordError("upto 0 must carry the zero hash")
        also_seqs = tuple(s for s, _ in self.also)
        _require_seq_list(also_seqs, above=self.upto)
        _require_seq_list(self.missing, above=self.upto)
        for _, digest in self.also:
            _require_hash(digest)
            if digest == ZERO:
                raise RecordError("also entries need a real hash")
        if set(also_seqs) & set(self.missing):
            raise RecordError("a seq cannot be both received and missing")

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "upto": self.upto,
            "upto_hash": self.upto_hash.hex(),
            "also": [[s, h.hex()] for s, h in self.also],
            "missing": list(self.missing),
        }

    @classmethod
    def from_json(cls, value: Any) -> Ack:
        """Parse an untrusted ack.

        Raises:
            RecordError: If the value is malformed.
        """
        d = _obj(value, {"upto", "upto_hash", "also", "missing"})
        also = tuple((_int(pair[0]), _hash(pair[1])) for pair in _pairs(d["also"]))
        return cls(_int(d["upto"]), _hash(d["upto_hash"]), also, _ints(d["missing"]))


@dataclass(frozen=True)
class Envelope:
    """The signed record that travels with every message, in the envelope header."""

    kind: EnvelopeKind
    sender: ANSName
    sender_cert: CertFingerprint
    receiver: ANSName
    conv: bytes | None
    seq: int
    prev: bytes
    payload_hash: bytes
    ack: Ack
    abandoned: tuple[int, ...]
    ack_policy: AckPolicy
    pin: Pin
    sig: bytes = b""

    def __post_init__(self) -> None:
        """Check the kind-specific rules.

        Raises:
            RecordError: If a rule is broken.
        """
        if self.sender == self.receiver:
            raise RecordError("sender and receiver must differ")
        if self.conv is not None:
            _require_hash(self.conv)
        _require_hash(self.prev)
        _require_hash(self.payload_hash)
        _require_seq_list(self.abandoned, above=0, windowed=False)
        if self.sig and len(self.sig) != SIGNATURE_LENGTH:
            raise RecordError("bad signature length")
        if self.kind is EnvelopeKind.MSG:
            _require_seq(self.seq, minimum=1)
            if self.seq == 1 and self.prev != ZERO:
                raise RecordError("seq 1 has no previous message")
        elif self.seq != 0 or self.prev != ZERO or self.payload_hash != ZERO:
            raise RecordError("an ack-only message has no seq, prev or payload")

    def body(self) -> dict[str, Any]:
        """Return the signed fields as JSON."""
        return {
            "v": PROTOCOL_VERSION,
            "kind": self.kind.value,
            "sender": str(self.sender),
            "sender_cert": str(self.sender_cert),
            "receiver": str(self.receiver),
            "conv": self.conv.hex() if self.conv is not None else None,
            "seq": self.seq,
            "prev": self.prev.hex(),
            "payload_hash": self.payload_hash.hex(),
            "ack": self.ack.to_json(),
            "abandoned": list(self.abandoned),
            "ack_policy": self.ack_policy.value,
            "pin": self.pin.to_json(),
        }

    def obj_hash(self) -> bytes:
        """Return the hash of the signed fields; it names this envelope."""
        return sha256(canonical(self.body()))

    def signed(self, signer: Signer) -> Envelope:
        """Return a copy signed for ``Purpose.ENVELOPE``."""
        return replace(self, sig=signer.sign(Purpose.ENVELOPE, self.obj_hash()))

    def signature_valid(self, public_key: ec.EllipticCurvePublicKey) -> bool:
        """Return whether the signature is valid for ``public_key``."""
        return verify_signature(public_key, Purpose.ENVELOPE, self.obj_hash(), self.sig)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form with the signature."""
        return {**self.body(), "sig": self.sig.hex()}

    @classmethod
    def from_json(cls, value: Any) -> Envelope:
        """Parse an untrusted, signed envelope.

        Raises:
            RecordError: If the value is malformed or unsigned.
        """
        d = _obj(value, {*_ENVELOPE_KEYS, "sig"})
        if d["v"] != PROTOCOL_VERSION:
            raise RecordError("unsupported protocol version")
        sig = _hex(d["sig"], SIGNATURE_LENGTH)
        return cls(
            kind=_enum(EnvelopeKind, d["kind"]),
            sender=_name(d["sender"]),
            sender_cert=_fingerprint(d["sender_cert"]),
            receiver=_name(d["receiver"]),
            conv=None if d["conv"] is None else _hash(d["conv"]),
            seq=_int(d["seq"]),
            prev=_hash(d["prev"]),
            payload_hash=_hash(d["payload_hash"]),
            ack=Ack.from_json(d["ack"]),
            abandoned=_ints(d["abandoned"]),
            ack_policy=_enum(AckPolicy, d["ack_policy"]),
            pin=Pin.from_json(d["pin"]),
            sig=sig,
        )

    def encode(self) -> str:
        """Return the ``A2A-Trust-Envelope`` header value.

        Raises:
            RecordError: If the envelope is unsigned or the header would be too large.
        """
        if not self.sig:
            raise RecordError("envelope is not signed")
        try:
            return encode_header(self.to_json())
        except CodecError as error:
            raise RecordError(str(error)) from None

    @classmethod
    def decode(cls, header: str) -> Envelope:
        """Parse an untrusted ``A2A-Trust-Envelope`` header.

        Raises:
            RecordError: If the header is malformed.
        """
        try:
            return cls.from_json(decode_header(header))
        except CodecError as error:
            raise RecordError(str(error)) from None


_ENVELOPE_KEYS = frozenset(
    {
        "v",
        "kind",
        "sender",
        "sender_cert",
        "receiver",
        "conv",
        "seq",
        "prev",
        "payload_hash",
        "ack",
        "abandoned",
        "ack_policy",
        "pin",
    }
)


@dataclass(frozen=True)
class Entry:
    """One line of the append-only log.

    ``head_after`` chains the entry to the one before it:
    ``head_after = sha256(state_before.head || entry_hash)``.
    """

    index: int
    kind: EntryKind
    ts: int
    peer: ANSName
    conv: bytes | None
    seq: int
    obj_hash: bytes
    envelope: Envelope | None
    detail: str | None
    state_before: Pin
    head_after: bytes = ZERO
    sig: bytes = b""

    def __post_init__(self) -> None:
        """Check that the fields agree with the kind and the stored envelope.

        Raises:
            RecordError: If a rule is broken.
        """
        _require_seq(self.index, minimum=0)
        _require_seq(self.ts, minimum=0)
        _require_seq(self.seq, minimum=0)
        _require_hash(self.obj_hash)
        _require_hash(self.head_after)
        if self.conv is not None:
            _require_hash(self.conv)
        if self.detail is not None and not _DETAIL_RE.fullmatch(self.detail):
            raise RecordError("detail must be a short lower-case code")
        if (self.envelope is not None) != (self.kind in ENVELOPE_KINDS):
            raise RecordError("entry kind and stored envelope disagree")
        if self.envelope is not None:
            self._check_envelope(self.envelope)
        elif self.kind in GAP_KINDS:
            if self.seq < 1 or self.obj_hash != gap_id(self.peer, self.seq):
                raise RecordError("a gap entry must name its peer and seq")
        elif self.seq < 1:
            raise RecordError("a TIMEOUT entry names the seq it gave up on")

    def _check_envelope(self, env: Envelope) -> None:
        """Check the entry's copies of peer, conv, seq and hash against the envelope."""
        peer = env.receiver if self.kind in OUTGOING_KINDS else env.sender
        if (peer, env.conv, env.seq, env.obj_hash()) != (
            self.peer,
            self.conv,
            self.seq,
            self.obj_hash,
        ):
            raise RecordError("entry does not match its envelope")

    def body(self) -> dict[str, Any]:
        """Return the hashed fields as JSON (everything but ``head_after`` and ``sig``)."""
        return {
            "index": self.index,
            "kind": self.kind.value,
            "ts": self.ts,
            "peer": str(self.peer),
            "conv": self.conv.hex() if self.conv is not None else None,
            "seq": self.seq,
            "obj_hash": self.obj_hash.hex(),
            "envelope": self.envelope.to_json() if self.envelope is not None else None,
            "detail": self.detail,
            "state_before": self.state_before.to_json(),
        }

    def entry_hash(self) -> bytes:
        """Return the hash of the body; it is the entry's Merkle leaf."""
        return sha256(canonical(self.body()))

    def chained(self, signer: Signer) -> Entry:
        """Return a copy with ``head_after`` computed and the entry signed."""
        digest = self.entry_hash()
        return replace(
            self,
            head_after=sha256(self.state_before.head + digest),
            sig=signer.sign(Purpose.ENTRY, digest),
        )

    def head_valid(self) -> bool:
        """Return whether ``head_after`` follows from ``state_before`` and the body."""
        return self.head_after == sha256(self.state_before.head + self.entry_hash())

    def signature_valid(self, public_key: ec.EllipticCurvePublicKey) -> bool:
        """Return whether the entry signature is valid for ``public_key``."""
        return verify_signature(public_key, Purpose.ENTRY, self.entry_hash(), self.sig)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {**self.body(), "head_after": self.head_after.hex(), "sig": self.sig.hex()}

    @classmethod
    def from_json(cls, value: Any) -> Entry:
        """Parse an entry read back from a log file.

        Raises:
            RecordError: If the value is malformed.
        """
        d = _obj(
            value,
            {
                "index",
                "kind",
                "ts",
                "peer",
                "conv",
                "seq",
                "obj_hash",
                "envelope",
                "detail",
                "state_before",
                "head_after",
                "sig",
            },
        )
        detail = d["detail"]
        if detail is not None and not isinstance(detail, str):
            raise RecordError("bad detail")
        return cls(
            index=_int(d["index"]),
            kind=_enum(EntryKind, d["kind"]),
            ts=_int(d["ts"]),
            peer=_name(d["peer"]),
            conv=None if d["conv"] is None else _hash(d["conv"]),
            seq=_int(d["seq"]),
            obj_hash=_hash(d["obj_hash"]),
            envelope=None if d["envelope"] is None else Envelope.from_json(d["envelope"]),
            detail=detail,
            state_before=Pin.from_json(d["state_before"]),
            head_after=_hash(d["head_after"]),
            sig=_hex(d["sig"], SIGNATURE_LENGTH),
        )


@dataclass(frozen=True)
class Block:
    """A sealed group of entries: a Merkle root over their hashes, linked to the previous block.

    ``signer`` names the certificate whose key signed the block and every entry in it.
    """

    height: int
    prev_block: bytes
    root: bytes
    first_index: int
    last_index: int
    last_head: bytes
    ts: int
    signer: CertFingerprint
    sig: bytes = b""

    def __post_init__(self) -> None:
        """Check the bounds.

        Raises:
            RecordError: If a rule is broken.
        """
        _require_seq(self.height, minimum=1)
        _require_seq(self.first_index, minimum=0)
        _require_seq(self.last_index, minimum=self.first_index)
        _require_seq(self.ts, minimum=0)
        for digest in (self.prev_block, self.root, self.last_head):
            _require_hash(digest)

    def body(self) -> dict[str, Any]:
        """Return the signed fields as JSON."""
        return {
            "height": self.height,
            "prev_block": self.prev_block.hex(),
            "root": self.root.hex(),
            "first_index": self.first_index,
            "last_index": self.last_index,
            "last_head": self.last_head.hex(),
            "ts": self.ts,
            "signer": str(self.signer),
        }

    def signed(self, signer: Signer) -> Block:
        """Return a copy signed for ``Purpose.BLOCK``."""
        return replace(self, sig=signer.sign(Purpose.BLOCK, canonical(self.body())))

    def signature_valid(self, public_key: ec.EllipticCurvePublicKey) -> bool:
        """Return whether the block signature is valid for ``public_key``."""
        return verify_signature(public_key, Purpose.BLOCK, canonical(self.body()), self.sig)

    def block_hash(self) -> bytes:
        """Return the hash that the next block links to and the head restarts from."""
        return sha256(canonical(self.body()) + self.sig)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {**self.body(), "sig": self.sig.hex()}

    @classmethod
    def from_json(cls, value: Any) -> Block:
        """Parse a block read back from a log file.

        Raises:
            RecordError: If the value is malformed.
        """
        d = _obj(value, {*_BLOCK_KEYS, "sig"})
        return cls(
            height=_int(d["height"]),
            prev_block=_hash(d["prev_block"]),
            root=_hash(d["root"]),
            first_index=_int(d["first_index"]),
            last_index=_int(d["last_index"]),
            last_head=_hash(d["last_head"]),
            ts=_int(d["ts"]),
            signer=_fingerprint(d["signer"]),
            sig=_hex(d["sig"], SIGNATURE_LENGTH),
        )


_BLOCK_KEYS = frozenset(
    {"height", "prev_block", "root", "first_index", "last_index", "last_head", "ts", "signer"}
)


def _obj(value: Any, keys: set[str] | frozenset[str]) -> dict[str, Any]:
    """Return ``value`` if it is an object with exactly ``keys``."""
    if not isinstance(value, dict) or set(value) != set(keys):
        raise RecordError("unexpected fields")
    return value


def _int(value: Any) -> int:
    """Return a JSON integer (not a bool)."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise RecordError("expected an integer")
    return value


def _ints(value: Any) -> tuple[int, ...]:
    """Return a list of integers, at most ``MAX_WINDOW`` long."""
    if not isinstance(value, list) or len(value) > MAX_WINDOW:
        raise RecordError("expected a short list of integers")
    return tuple(_int(item) for item in value)


def _pairs(value: Any) -> list[list[Any]]:
    """Return a list of two-item lists, at most ``MAX_WINDOW`` long."""
    if not isinstance(value, list) or len(value) > MAX_WINDOW:
        raise RecordError("expected a short list of pairs")
    if not all(isinstance(item, list) and len(item) == 2 for item in value):
        raise RecordError("expected pairs")
    return value


def _hex(value: Any, length: int) -> bytes:
    """Return ``length`` bytes from lower-case hex."""
    if not isinstance(value, str) or len(value) != 2 * length or not _HEX_RE.fullmatch(value):
        raise RecordError("expected lower-case hex")
    return bytes.fromhex(value)


def _hash(value: Any) -> bytes:
    """Return a 32-byte hash from hex."""
    return _hex(value, HASH_BYTES)


def _name(value: Any) -> ANSName:
    """Return an ANSName."""
    if not isinstance(value, str):
        raise RecordError("expected an ANSName")
    try:
        return ANSName.parse(value)
    except InvalidANSNameError:
        raise RecordError("bad ANSName") from None


def _fingerprint(value: Any) -> CertFingerprint:
    """Return a certificate fingerprint in its canonical lower-case form."""
    if not isinstance(value, str):
        raise RecordError("expected a fingerprint")
    try:
        fingerprint = CertFingerprint.parse(value)
    except InvalidFingerprintError:
        raise RecordError("bad fingerprint") from None
    if str(fingerprint) != value:
        raise RecordError("fingerprint must be lower-case")
    return fingerprint


def _enum(enum: type[Any], value: Any) -> Any:
    """Return the member of ``enum`` with ``value``."""
    try:
        return enum(value)
    except ValueError:
        raise RecordError("unknown value") from None


def _require_hash(value: bytes) -> None:
    """Require a 32-byte value."""
    if not isinstance(value, bytes) or len(value) != HASH_BYTES:
        raise RecordError("hashes are 32 bytes")


def _require_seq(value: int, minimum: int) -> None:
    """Require an integer in ``minimum..MAX_SAFE_INT``."""
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not minimum <= value <= MAX_SAFE_INT
    ):
        raise RecordError("integer out of range")


def _require_seq_list(seqs: tuple[int, ...], above: int, windowed: bool = True) -> None:
    """Require at most ``MAX_WINDOW`` strictly increasing seqs above ``above``.

    With ``windowed``, every seq must also be at most ``above + MAX_WINDOW``.
    """
    if len(seqs) > MAX_WINDOW:
        raise RecordError("list too long")
    previous = above
    for seq in seqs:
        _require_seq(seq, minimum=1)
        if seq <= previous or (windowed and seq > above + MAX_WINDOW):
            raise RecordError("seqs must be increasing and inside the window")
        previous = seq


ZERO_PIN = Pin(ZERO, ZERO)
"""The state of an empty ledger."""
