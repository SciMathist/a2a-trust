"""Test the mock ANS CA."""

import itertools
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from support.pki import ANS_NAME, NOW, make_csr, make_key

from a2a_trust.identity.certificates import verify_identity_certificate
from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.trust_store import TrustStore
from mock_ans.ca import CsrRejectedError, CsrRejectReason, MockCA

NAME = ANSName.parse(ANS_NAME)
AGENT_KEY = make_key(10)


def _ca(validity: timedelta = timedelta(days=30)) -> MockCA:
    """Create a CA with a fixed key, a fixed clock and counting serials."""
    serials = itertools.count(1)
    return MockCA.create(make_key(1), lambda: NOW, lambda: next(serials), validity)


def test_issued_certificate_passes_identity_verification() -> None:
    """A certificate from the mock CA passes the framework's own verifier."""
    ca = _ca()
    cert = ca.issue_identity(build_identity_csr(AGENT_KEY, NAME), NAME)

    identity = verify_identity_certificate(
        [cert], TrustStore((ca.root_certificate,)), NOW + timedelta(hours=1)
    )

    assert identity.ans_name == NAME
    assert identity.public_key == AGENT_KEY.public_key()
    assert identity.not_after == NOW + timedelta(days=30)


def test_validity_never_outlasts_the_root() -> None:
    """An issued certificate ends no later than the root certificate."""
    ca = _ca(validity=timedelta(days=100_000))
    cert = ca.issue_identity(build_identity_csr(AGENT_KEY, NAME), NAME)

    assert cert.not_valid_after_utc == ca.root_certificate.not_valid_after_utc


def test_csr_without_common_name_is_accepted() -> None:
    """ANS-2 makes the CSR Common Name optional."""
    assert _ca().issue_identity(make_csr(AGENT_KEY, common_name=None), NAME)


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"uris": (), "dns_names": ()}, CsrRejectReason.SUBJECT_ALT_NAME),
        ({"uris": ("ans://v2.0.0.invoice.agents.example",)}, CsrRejectReason.SUBJECT_ALT_NAME),
        ({"dns_names": ("other.agents.example",)}, CsrRejectReason.SUBJECT_ALT_NAME),
        (
            {"dns_names": ("invoice.agents.example", "x.agents.example")},
            CsrRejectReason.SUBJECT_ALT_NAME,
        ),
        ({"uris": (ANS_NAME, ANS_NAME)}, CsrRejectReason.SUBJECT_ALT_NAME),
        ({"common_name": "other.agents.example"}, CsrRejectReason.COMMON_NAME),
    ],
)
def test_rejects_csr_that_breaks_ans2(overrides: dict[str, Any], reason: CsrRejectReason) -> None:
    """Each ANS-2 violation in the CSR is refused with its reason."""
    with pytest.raises(CsrRejectedError) as caught:
        _ca().issue_identity(make_csr(AGENT_KEY, **overrides), NAME)

    assert caught.value.reason is reason


def test_rejects_non_p256_key() -> None:
    """A CSR for a key on another curve is refused."""
    with pytest.raises(CsrRejectedError) as caught:
        _ca().issue_identity(make_csr(make_key(10, ec.SECP384R1())), NAME)

    assert caught.value.reason is CsrRejectReason.KEY_TYPE


def test_rejects_csr_with_bad_signature() -> None:
    """A CSR whose signature does not match its contents is refused."""
    der = bytearray(make_csr(AGENT_KEY).public_bytes(Encoding.DER))
    der[-1] ^= 0x01
    tampered = x509.load_der_x509_csr(bytes(der))

    with pytest.raises(CsrRejectedError) as caught:
        _ca().issue_identity(tampered, NAME)

    assert caught.value.reason is CsrRejectReason.BAD_SIGNATURE


def test_save_and_load_round_trip(tmp_path: Path) -> None:
    """A loaded CA has the saved root and issues certificates it verifies."""
    _ca().save(tmp_path)
    loaded = MockCA.load(tmp_path, lambda: NOW, lambda: 7)
    cert = loaded.issue_identity(build_identity_csr(AGENT_KEY, NAME), NAME)

    assert loaded.root_certificate == _ca().root_certificate
    assert verify_identity_certificate([cert], TrustStore((loaded.root_certificate,)), NOW)


def test_save_never_overwrites(tmp_path: Path) -> None:
    """Saving twice into one directory fails, so a root key is never replaced."""
    _ca().save(tmp_path)

    with pytest.raises(FileExistsError):
        _ca().save(tmp_path)
