"""Sign and verify with the P-256 identity key, with every signature tagged by purpose.

A signature covers ``len(tag) || tag || data``. The tag names the purpose, so a
signature made for an envelope never verifies as a block. Signatures are raw
``r || s`` (64 bytes), deterministic (RFC 6979) and in low-S form, so each
message has exactly one valid signature per key.
"""

from __future__ import annotations

from enum import Enum
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

SIGNATURE_LENGTH = 64
_SCALAR_LENGTH = 32
# Order of the P-256 group (FIPS 186-4, D.1.2.3).
_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_ALGORITHM = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)


class Purpose(Enum):
    """What a signature is for. Each purpose has its own domain tag."""

    ENVELOPE = "envelope"
    BLOCK = "block"
    ENTRY = "entry"

    @property
    def tag(self) -> bytes:
        """Return the domain tag, for example ``b"a2a-trust/v1/envelope"``."""
        return f"a2a-trust/v1/{self.value}".encode("ascii")


class Signer(Protocol):
    """Strategy that signs with an identity key it never exposes."""

    def public_key(self) -> ec.EllipticCurvePublicKey:
        """Return the public half of the identity key."""
        ...

    def sign(self, purpose: Purpose, data: bytes) -> bytes:
        """Return the 64-byte signature of ``data`` for ``purpose``."""
        ...


class KeySigner:
    """Sign with an in-memory P-256 private key."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        """Wrap ``private_key``.

        Raises:
            ValueError: If the key is not on the P-256 curve.
        """
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("identity key must be ECDSA P-256")
        self._key = private_key

    def public_key(self) -> ec.EllipticCurvePublicKey:
        """Return the public half of the identity key."""
        return self._key.public_key()

    def sign(self, purpose: Purpose, data: bytes) -> bytes:
        """Return the deterministic, low-S, 64-byte signature of ``data`` for ``purpose``."""
        r, s = decode_dss_signature(self._key.sign(_tagged(purpose, data), _ALGORITHM))
        if s > _P256_ORDER // 2:
            s = _P256_ORDER - s
        return r.to_bytes(_SCALAR_LENGTH, "big") + s.to_bytes(_SCALAR_LENGTH, "big")


def verify_signature(
    public_key: ec.EllipticCurvePublicKey, purpose: Purpose, data: bytes, signature: bytes
) -> bool:
    """Return whether ``signature`` is the valid signature of ``data`` for ``purpose``.

    Returns ``False`` for any malformed input: a key that is not P-256, a wrong
    length, a scalar out of range, or a high-S signature.
    """
    if not isinstance(public_key.curve, ec.SECP256R1) or len(signature) != SIGNATURE_LENGTH:
        return False
    r = int.from_bytes(signature[:_SCALAR_LENGTH], "big")
    s = int.from_bytes(signature[_SCALAR_LENGTH:], "big")
    if not (0 < r < _P256_ORDER and 0 < s <= _P256_ORDER // 2):
        return False
    try:
        public_key.verify(encode_dss_signature(r, s), _tagged(purpose, data), _ALGORITHM)
    except InvalidSignature:
        return False
    return True


def _tagged(purpose: Purpose, data: bytes) -> bytes:
    """Prefix ``data`` with the length-prefixed purpose tag."""
    tag = purpose.tag
    return len(tag).to_bytes(2, "big") + tag + data
