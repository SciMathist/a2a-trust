"""Test purpose-tagged P-256 signing and verification."""

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from a2a_trust.identity.signing import (
    SIGNATURE_LENGTH,
    KeySigner,
    Purpose,
    verify_signature,
)

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
DATA = b"entry bytes"


def _signer(secret: int = 1001) -> KeySigner:
    """Build a signer from a fixed private scalar."""
    return KeySigner(ec.derive_private_key(secret, ec.SECP256R1()))


def _high_s(signature: bytes) -> bytes:
    """Return the malleable twin ``(r, n - s)`` of a low-S signature."""
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (P256_ORDER - s).to_bytes(32, "big")


def test_signature_round_trips() -> None:
    """A signature verifies with the signer's public key and purpose."""
    signer = _signer()
    signature = signer.sign(Purpose.ENVELOPE, DATA)

    assert len(signature) == SIGNATURE_LENGTH
    assert verify_signature(signer.public_key(), Purpose.ENVELOPE, DATA, signature)


def test_signing_is_deterministic() -> None:
    """The same key, purpose and data always give the same signature."""
    assert _signer().sign(Purpose.BLOCK, DATA) == _signer().sign(Purpose.BLOCK, DATA)


def test_signatures_are_low_s() -> None:
    """Every signature has ``s`` in the lower half of the group order."""
    signer = _signer()
    for index in range(32):
        signature = signer.sign(Purpose.ENVELOPE, index.to_bytes(4, "big"))
        assert int.from_bytes(signature[32:], "big") <= P256_ORDER // 2


@pytest.mark.parametrize(
    ("made_for", "checked_as"),
    [(a, b) for a in Purpose for b in Purpose if a is not b],
)
def test_signature_never_verifies_for_another_purpose(
    made_for: Purpose, checked_as: Purpose
) -> None:
    """A signature made for one purpose fails for every other purpose."""
    signer = _signer()

    assert not verify_signature(signer.public_key(), checked_as, DATA, signer.sign(made_for, DATA))


def test_envelope_signature_does_not_verify_as_block() -> None:
    """A signature made for one purpose fails for the other."""
    signer = _signer()
    signature = signer.sign(Purpose.ENVELOPE, DATA)

    assert not verify_signature(signer.public_key(), Purpose.BLOCK, DATA, signature)


def test_purpose_tags_are_distinct_and_versioned() -> None:
    """Each purpose has its own tag under the ``a2a-trust/v1`` namespace."""
    tags = {purpose.tag for purpose in Purpose}

    assert len(tags) == len(Purpose)
    assert all(tag.startswith(b"a2a-trust/v1/") for tag in tags)


def test_rejects_wrong_key() -> None:
    """A signature does not verify under another key."""
    signature = _signer(1001).sign(Purpose.ENVELOPE, DATA)

    assert not verify_signature(_signer(2002).public_key(), Purpose.ENVELOPE, DATA, signature)


def test_rejects_changed_data() -> None:
    """A signature does not verify for different data."""
    signer = _signer()
    signature = signer.sign(Purpose.ENVELOPE, DATA)

    assert not verify_signature(signer.public_key(), Purpose.ENVELOPE, DATA + b"!", signature)


def test_rejects_high_s_twin() -> None:
    """The malleable ``(r, n - s)`` form of a valid signature is rejected."""
    signer = _signer()
    signature = signer.sign(Purpose.ENVELOPE, DATA)

    assert not verify_signature(signer.public_key(), Purpose.ENVELOPE, DATA, _high_s(signature))


@pytest.mark.parametrize(
    "signature",
    [
        b"",
        b"\x00" * 63,
        b"\x00" * 65,
        b"\x00" * 64,
        b"\x00" * 32 + b"\x01" * 32,
        P256_ORDER.to_bytes(32, "big") + b"\x01" * 32,
        b"\xff" * 64,
    ],
)
def test_rejects_malformed_signatures(signature: bytes) -> None:
    """Wrong lengths and out-of-range scalars return False instead of raising."""
    assert not verify_signature(_signer().public_key(), Purpose.ENVELOPE, DATA, signature)


def test_rejects_non_p256_public_key() -> None:
    """Verification with a key on another curve returns False."""
    other = ec.derive_private_key(1001, ec.SECP384R1()).public_key()

    assert not verify_signature(other, Purpose.ENVELOPE, DATA, b"\x01" * 64)


def test_signer_rejects_non_p256_key() -> None:
    """The signer accepts only a P-256 private key."""
    with pytest.raises(ValueError, match="P-256"):
        KeySigner(ec.derive_private_key(1001, ec.SECP384R1()))
