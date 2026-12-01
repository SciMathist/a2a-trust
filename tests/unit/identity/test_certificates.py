"""Test ANS Identity Certificate verification."""

from datetime import timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID
from support.pki import (
    AGENT_HOST,
    ANS_NAME,
    NOW,
    issue_identity,
    make_intermediate,
    make_key,
    make_root,
)

from a2a_trust.identity.certificates import (
    MAX_CHAIN_LENGTH,
    CertificateRejectedError,
    RejectReason,
    VerifiedIdentity,
    load_pem_chain,
    verify_identity_certificate,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.trust_store import TrustStore

ROOT = make_root()
LEAF_KEY = make_key(10)


def _verify(cert: x509.Certificate, *intermediates: x509.Certificate) -> VerifiedIdentity:
    """Verify ``cert`` against a store that trusts only ``ROOT``."""
    return verify_identity_certificate([cert, *intermediates], TrustStore((ROOT.cert,)), NOW)


def _rejection(cert: x509.Certificate) -> RejectReason:
    """Return the reason ``cert`` is rejected; fail the test if it is accepted."""
    with pytest.raises(CertificateRejectedError) as caught:
        _verify(cert)
    return caught.value.reason


def test_accepts_a_good_certificate() -> None:
    """A well-formed certificate from the trusted root yields the peer identity."""
    cert = issue_identity(ROOT, LEAF_KEY)

    identity = _verify(cert)

    assert identity.ans_name == ANSName.parse(ANS_NAME)
    assert identity.fingerprint == CertFingerprint.of(cert)
    assert identity.public_key == LEAF_KEY.public_key()
    assert identity.not_after == NOW + timedelta(days=30)
    assert identity.certificate == cert


def test_accepts_a_chain_through_an_intermediate() -> None:
    """A leaf issued by an intermediate verifies when the intermediate is sent."""
    intermediate = make_intermediate(ROOT)

    identity = _verify(issue_identity(intermediate, LEAF_KEY), intermediate.cert)

    assert identity.ans_name == ANSName.parse(ANS_NAME)


def test_rejects_intermediate_leaf_without_the_intermediate() -> None:
    """A leaf whose issuer is missing from the chain is untrusted."""
    leaf = issue_identity(make_intermediate(ROOT), LEAF_KEY)

    assert _rejection(leaf) is RejectReason.UNTRUSTED_CHAIN


def test_accepts_certificate_without_common_name() -> None:
    """ANS-2 makes the Common Name optional."""
    assert _verify(issue_identity(ROOT, LEAF_KEY, common_name=None))


def test_accepts_dns_san_in_upper_case() -> None:
    """DNS names compare without regard to letter case."""
    assert _verify(issue_identity(ROOT, LEAF_KEY, dns_names=(AGENT_HOST.upper(),)))


def test_rejects_certificate_from_another_ca() -> None:
    """A certificate from an untrusted CA is rejected."""
    other = make_root(2, "Other Root")

    assert _rejection(issue_identity(other, LEAF_KEY)) is RejectReason.UNTRUSTED_CHAIN


def test_rejects_certificate_signed_by_a_key_posing_as_the_root() -> None:
    """A CA with the trusted root's name but another key is rejected."""
    impostor = make_root(3, name="A2A Trust Test Root")

    assert _rejection(issue_identity(impostor, LEAF_KEY)) is RejectReason.UNTRUSTED_CHAIN


def test_rejects_expired_certificate() -> None:
    """A certificate past ``not_after`` is rejected."""
    cert = issue_identity(
        ROOT, LEAF_KEY, not_before=NOW - timedelta(days=30), not_after=NOW - timedelta(seconds=1)
    )

    assert _rejection(cert) is RejectReason.EXPIRED


def test_rejects_not_yet_valid_certificate() -> None:
    """A certificate before ``not_before`` is rejected."""
    cert = issue_identity(ROOT, LEAF_KEY, not_before=NOW + timedelta(seconds=1))

    assert _rejection(cert) is RejectReason.NOT_YET_VALID


@pytest.mark.parametrize(
    ("ekus", "reason"),
    [
        (None, RejectReason.EXTENDED_KEY_USAGE),
        ((ExtendedKeyUsageOID.SERVER_AUTH,), RejectReason.EXTENDED_KEY_USAGE),
    ],
)
def test_rejects_missing_client_auth(
    ekus: tuple[x509.ObjectIdentifier, ...] | None, reason: RejectReason
) -> None:
    """EKU must exist and contain ``clientAuth``; the library alone accepts no EKU."""
    assert _rejection(issue_identity(ROOT, LEAF_KEY, ekus=ekus)) is reason


def test_rejects_missing_digital_signature_key_usage() -> None:
    """KU must include ``digitalSignature``; the library alone does not check it."""
    cert = issue_identity(ROOT, LEAF_KEY, digital_signature=False)

    assert _rejection(cert) is RejectReason.KEY_USAGE


@pytest.mark.parametrize(
    "overrides",
    [
        {"uris": (), "dns_names": ()},
        {"uris": ()},
        {"uris": (ANS_NAME, "ans://v2.0.0.invoice.agents.example")},
        {"uris": ("https://invoice.agents.example",)},
        {"uris": ("ans://v1.0.0.Invoice.agents.example",)},
        {"dns_names": ()},
        {"dns_names": (AGENT_HOST, "other.agents.example")},
        {"dns_names": ("other.agents.example",)},
        {"extra_names": (x509.RFC822Name("ops@agents.example"),)},
    ],
)
def test_rejects_bad_subject_alt_names(overrides: dict[str, Any]) -> None:
    """SAN must hold exactly one ANSName URI and one DNS name equal to its host."""
    cert = issue_identity(ROOT, LEAF_KEY, **overrides)

    assert _rejection(cert) is RejectReason.SUBJECT_ALT_NAME


def test_rejects_common_name_other_than_the_host() -> None:
    """A Common Name, when set, must equal the agent host (ANS-2)."""
    cert = issue_identity(ROOT, LEAF_KEY, common_name="other.agents.example")

    assert _rejection(cert) is RejectReason.COMMON_NAME


@pytest.mark.parametrize("curve", [ec.SECP384R1(), ec.SECP256K1()])
def test_rejects_non_p256_key(curve: ec.EllipticCurve) -> None:
    """The identity key must be ECDSA P-256."""
    cert = issue_identity(ROOT, make_key(10, curve))

    assert _rejection(cert) is RejectReason.KEY_TYPE


def test_rejects_empty_chain() -> None:
    """An empty chain is malformed."""
    with pytest.raises(CertificateRejectedError) as caught:
        verify_identity_certificate([], TrustStore((ROOT.cert,)), NOW)

    assert caught.value.reason is RejectReason.MALFORMED


def test_rejects_overlong_chain() -> None:
    """A chain longer than ``MAX_CHAIN_LENGTH`` is rejected before any parsing."""
    cert = issue_identity(ROOT, LEAF_KEY)

    with pytest.raises(CertificateRejectedError) as caught:
        _verify(cert, *[ROOT.cert] * MAX_CHAIN_LENGTH)

    assert caught.value.reason is RejectReason.CHAIN_TOO_LONG


def test_requires_time_zone_aware_clock() -> None:
    """A naive ``now`` is a programming error, not a peer error."""
    with pytest.raises(ValueError, match="time-zone"):
        verify_identity_certificate(
            [issue_identity(ROOT, LEAF_KEY)], TrustStore((ROOT.cert,)), NOW.replace(tzinfo=None)
        )


def test_error_message_is_only_the_reason_code() -> None:
    """No peer-controlled text reaches the exception message."""
    with pytest.raises(CertificateRejectedError) as caught:
        _verify(issue_identity(make_root(2, "Evil\nRoot"), LEAF_KEY))

    assert str(caught.value) == "untrusted_chain"


def test_loads_a_pem_chain() -> None:
    """A PEM bundle loads leaf first, in order."""
    intermediate = make_intermediate(ROOT)
    leaf = issue_identity(intermediate, LEAF_KEY)
    pem = leaf.public_bytes(Encoding.PEM) + intermediate.cert.public_bytes(Encoding.PEM)

    assert load_pem_chain(pem) == (leaf, intermediate.cert)


@pytest.mark.parametrize("pem", [b"", b"not pem", b"-----BEGIN CERTIFICATE-----\nAAAA\n"])
def test_rejects_malformed_pem(pem: bytes) -> None:
    """Bytes that hold no valid certificate are rejected as malformed."""
    with pytest.raises(CertificateRejectedError) as caught:
        load_pem_chain(pem)

    assert caught.value.reason is RejectReason.MALFORMED


def test_trust_store_loads_pem_and_rejects_empty() -> None:
    """The trust store loads roots from PEM and refuses to be empty."""
    store = TrustStore.from_pem(ROOT.cert.public_bytes(Encoding.PEM))

    assert store.roots == (ROOT.cert,)
    with pytest.raises(ValueError, match="at least one"):
        TrustStore(())
