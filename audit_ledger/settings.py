"""1 Settings and helpers.

Constants, the hash function, and signing with a domain tag so a signature
made for one purpose cannot be reused for another.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

PROTOCOL_VERSION = 1

# 32 zero bytes: the pin of a ledger with no entries and no blocks.
ZERO = "00" * 32

# Domain tags. A signature over an envelope can never verify as a block.
TAG_ENVELOPE = b"a2a-ledger/v1/envelope"
TAG_BLOCK = b"a2a-ledger/v1/block"


@dataclass(frozen=True)
class LedgerSettings:
    """Tunable timing. The defaults are guesses, not measurements."""

    n_seal: int = 64  # seal a block after this many open entries
    t_seal: float = 5.0  # ...or after this many seconds with open entries
    ack_delay: float = 0.5  # wait this long for a real message to carry an ack
    ack_deadline: float = 120.0  # no ack by then -> TIMEOUT entry

    @classmethod
    def from_env(cls) -> "LedgerSettings":
        d = cls()
        return cls(
            n_seal=int(os.getenv("A2A_LEDGER_N_SEAL", d.n_seal)),
            t_seal=float(os.getenv("A2A_LEDGER_T_SEAL", d.t_seal)),
            ack_delay=float(os.getenv("A2A_LEDGER_ACK_DELAY", d.ack_delay)),
            ack_deadline=float(os.getenv("A2A_LEDGER_ACK_DEADLINE", d.ack_deadline)),
        )


def sha256_hex(*parts: bytes) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.hexdigest()


def canonical(obj: Any) -> bytes:
    """Deterministic JSON bytes: the only form that is ever hashed or signed."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _tagged(tag: bytes, data: bytes) -> bytes:
    # Length-prefix the tag so (tag, data) splits are unambiguous.
    return len(tag).to_bytes(2, "big") + tag + data


class Signer:
    """An ed25519 identity. The private key never leaves this object."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._key = private_key
        self.public_hex = (
            private_key.public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
            .hex()
        )

    @classmethod
    def generate(cls) -> "Signer":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load_or_create(cls, path: Path) -> "Signer":
        if path.exists():
            return cls(Ed25519PrivateKey.from_private_bytes(path.read_bytes()))
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        return cls(key)

    def sign(self, tag: bytes, data: bytes) -> str:
        return self._key.sign(_tagged(tag, data)).hex()


def verify(public_hex: str, tag: bytes, data: bytes, sig_hex: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        key.verify(bytes.fromhex(sig_hex), _tagged(tag, data))
        return True
    except (InvalidSignature, ValueError):
        return False
