"""2 Records.

The envelope travels with every message. An entry is one line in the log.
A block is a sealed group of entries. None of them ever holds a payload,
only its hash.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Literal

from .settings import (
    PROTOCOL_VERSION,
    TAG_BLOCK,
    TAG_ENVELOPE,
    Signer,
    canonical,
    sha256_hex,
    verify,
)

EnvelopeKind = Literal["msg", "ack"]
EntryKind = Literal["SEND", "RECV", "TIMEOUT"]


@dataclass(frozen=True)
class Pin:
    """The sender's ledger state from before its own entry."""

    block: str  # hash of the last sealed block (ZERO if none)
    head: str  # running head hash (ZERO if no entries yet)

    def to_dict(self) -> dict[str, str]:
        return {"block": self.block, "head": self.head}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Pin":
        return cls(block=d["block"], head=d["head"])


@dataclass(frozen=True)
class Ack:
    """Receipt: every message from the peer in this conversation up to and
    including `seq` was received; `env_hash` names the envelope at `seq`."""

    seq: int
    env_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "env_hash": self.env_hash}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Ack":
        return cls(seq=int(d["seq"]), env_hash=d["env_hash"])


@dataclass(frozen=True)
class Envelope:
    sender: str
    sender_key: str
    receiver: str
    conv: str
    seq: int  # per (sender, receiver, conv), counts msg and ack-only alike
    kind: EnvelopeKind
    payload_hash: str
    pin: Pin
    ack: Ack | None
    ts: float
    ack_first: bool = False
    reply_to: str | None = None
    v: int = PROTOCOL_VERSION
    sig: str = ""

    def body(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "sender": self.sender,
            "sender_key": self.sender_key,
            "receiver": self.receiver,
            "conv": self.conv,
            "seq": self.seq,
            "kind": self.kind,
            "payload_hash": self.payload_hash,
            "pin": self.pin.to_dict(),
            "ack": self.ack.to_dict() if self.ack else None,
            "ts": self.ts,
            "ack_first": self.ack_first,
            "reply_to": self.reply_to,
        }

    def signed(self, signer: Signer) -> "Envelope":
        sig = signer.sign(TAG_ENVELOPE, canonical(self.body()))
        return Envelope(**{**self._fields(), "sig": sig})

    def signature_valid(self, public_hex: str | None = None) -> bool:
        key = public_hex or self.sender_key
        return bool(self.sig) and verify(
            key, TAG_ENVELOPE, canonical(self.body()), self.sig
        )

    def hash(self) -> str:
        return sha256_hex(canonical(self.to_dict()))

    def to_dict(self) -> dict[str, Any]:
        return {**self.body(), "sig": self.sig}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Envelope":
        return cls(
            v=int(d.get("v", PROTOCOL_VERSION)),
            sender=d["sender"],
            sender_key=d["sender_key"],
            receiver=d["receiver"],
            conv=d["conv"],
            seq=int(d["seq"]),
            kind=d["kind"],
            payload_hash=d["payload_hash"],
            pin=Pin.from_dict(d["pin"]),
            ack=Ack.from_dict(d["ack"]) if d.get("ack") else None,
            ts=float(d["ts"]),
            ack_first=bool(d.get("ack_first", False)),
            reply_to=d.get("reply_to"),
            sig=d.get("sig", ""),
        )

    def encode(self) -> str:
        """Header-safe form (base64url of canonical JSON)."""
        return base64.urlsafe_b64encode(canonical(self.to_dict())).decode("ascii")

    @classmethod
    def decode(cls, value: str) -> "Envelope":
        padded = value + "=" * (-len(value) % 4)
        return cls.from_dict(json.loads(base64.urlsafe_b64decode(padded)))

    def _fields(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


def compute_head(prev: str, body: dict[str, Any]) -> str:
    """head_n = H(head_{n-1} || canonical(entry_body_n))."""
    return sha256_hex(bytes.fromhex(prev), canonical(body))


@dataclass(frozen=True)
class Entry:
    index: int  # global, contiguous from 1
    kind: EntryKind
    ts: float
    peer: str
    conv: str
    prev: str  # head before this entry (or the last block hash after a seal)
    env_hash: str | None = None
    envelope: dict[str, Any] | None = None  # hashes + signature only
    detail: dict[str, Any] | None = None  # e.g. TIMEOUT {"seq", "reason"}
    head: str = ""

    def body(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "kind": self.kind,
            "ts": self.ts,
            "peer": self.peer,
            "conv": self.conv,
            "prev": self.prev,
            "env_hash": self.env_hash,
            "envelope": self.envelope,
            "detail": self.detail,
        }

    def with_head(self) -> "Entry":
        return Entry(**{**self.body(), "head": compute_head(self.prev, self.body())})

    def head_valid(self) -> bool:
        return self.head == compute_head(self.prev, self.body())

    def to_record(self) -> dict[str, Any]:
        return {"t": "entry", **self.body(), "head": self.head}

    @classmethod
    def from_record(cls, r: dict[str, Any]) -> "Entry":
        return cls(**{k: r.get(k) for k in cls.__dataclass_fields__ if k in r})

    def get_envelope(self) -> Envelope | None:
        return Envelope.from_dict(self.envelope) if self.envelope else None


@dataclass(frozen=True)
class Block:
    height: int  # from 1
    prev_block: str  # ZERO for the first block
    root: str  # Merkle root over the heads of entries first..last
    first_index: int
    last_index: int
    ts: float
    signer_key: str
    sig: str = ""

    def body(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "prev_block": self.prev_block,
            "root": self.root,
            "first_index": self.first_index,
            "last_index": self.last_index,
            "ts": self.ts,
            "signer_key": self.signer_key,
        }

    def signed(self, signer: Signer) -> "Block":
        return Block(**{**self.body(), "sig": signer.sign(TAG_BLOCK, canonical(self.body()))})

    def signature_valid(self, public_hex: str | None = None) -> bool:
        return bool(self.sig) and verify(
            public_hex or self.signer_key, TAG_BLOCK, canonical(self.body()), self.sig
        )

    def hash(self) -> str:
        return sha256_hex(canonical({**self.body(), "sig": self.sig}))

    def to_record(self) -> dict[str, Any]:
        return {"t": "block", **self.body(), "sig": self.sig, "hash": self.hash()}

    @classmethod
    def from_record(cls, r: dict[str, Any]) -> "Block":
        return cls(
            height=int(r["height"]),
            prev_block=r["prev_block"],
            root=r["root"],
            first_index=int(r["first_index"]),
            last_index=int(r["last_index"]),
            ts=float(r["ts"]),
            signer_key=r["signer_key"],
            sig=r.get("sig", ""),
        )
