"""Test certificate fingerprints."""

import hashlib

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from support.pki import issue_identity, make_key, make_root

from a2a_trust.identity.fingerprint import CertFingerprint, InvalidFingerprintError


def test_hashes_the_full_certificate_der() -> None:
    """The fingerprint is SHA-256 over the whole DER certificate, as ANS defines it."""
    cert = issue_identity(make_root(), make_key(10))
    expected = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()

    assert str(CertFingerprint.of(cert)) == f"SHA256:{expected}"


def test_same_key_in_two_certificates_gives_two_fingerprints() -> None:
    """A renewed certificate with the same key gets a new fingerprint."""
    root, key = make_root(), make_key(10)

    first = CertFingerprint.of(issue_identity(root, key, serial=1))
    renewed = CertFingerprint.of(issue_identity(root, key, serial=2))

    assert first != renewed


def test_test_pki_is_deterministic() -> None:
    """Building the same certificate twice gives the same fingerprint."""
    first = CertFingerprint.of(issue_identity(make_root(), make_key(10)))
    second = CertFingerprint.of(issue_identity(make_root(), make_key(10)))

    assert first == second


def test_parse_round_trips_and_ignores_hex_case() -> None:
    """Parsing accepts any hex case and formats back in lower case."""
    text = "SHA256:" + "ab" * 32

    assert str(CertFingerprint.parse(text)) == text
    assert CertFingerprint.parse("SHA256:" + "AB" * 32) == CertFingerprint.parse(text)


def test_fingerprints_work_as_dict_keys() -> None:
    """Equal fingerprints hash equally, whatever hex case they were parsed from."""
    lower = CertFingerprint.parse("SHA256:" + "0f" * 32)
    upper = CertFingerprint.parse("SHA256:" + "0F" * 32)

    assert {lower: "found"}[upper] == "found"


def test_not_equal_to_other_types() -> None:
    """A fingerprint never equals its own string form."""
    text = "SHA256:" + "ab" * 32

    assert CertFingerprint.parse(text) != text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ab" * 32,
        "sha256:" + "ab" * 32,
        "SHA256:" + "ab" * 31,
        "SHA256:" + "ab" * 33,
        "SHA256:" + "zz" * 32,
        "SHA256:" + ":".join(["ab"] * 32),
        "SHA256:" + "ab" * 32 + "\n",
        "SHA256:" + "０" * 64,
    ],
)
def test_parse_rejects_malformed_text(text: str) -> None:
    """Anything but ``SHA256:`` plus 64 hex digits is rejected."""
    with pytest.raises(InvalidFingerprintError):
        CertFingerprint.parse(text)


def test_rejects_wrong_digest_length() -> None:
    """A digest must be 32 bytes."""
    with pytest.raises(InvalidFingerprintError):
        CertFingerprint(b"\x00" * 31)
