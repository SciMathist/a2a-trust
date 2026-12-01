"""Test lifecycle status checks."""

import asyncio

import pytest
from support.pki import NOW, issue_identity, make_key, make_root

from a2a_trust.identity.certificates import (
    CertificateRejectedError,
    RejectReason,
    VerifiedIdentity,
    verify_identity_certificate,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.status import (
    LifecycleStatus,
    StaticStatusClient,
    StatusUnavailableError,
    require_active,
)
from a2a_trust.identity.trust_store import TrustStore

ROOT = make_root()


def _identity(serial: int = 1000) -> VerifiedIdentity:
    """Return a verified identity for a certificate with the given serial."""
    cert = issue_identity(ROOT, make_key(10), serial=serial)
    return verify_identity_certificate([cert], TrustStore((ROOT.cert,)), NOW)


def _reason(client: StaticStatusClient, identity: VerifiedIdentity) -> RejectReason:
    """Return why ``require_active`` rejects; fail the test if it passes."""
    with pytest.raises(CertificateRejectedError) as caught:
        asyncio.run(require_active(client, identity))
    return caught.value.reason


def test_uses_the_ans1_state_names() -> None:
    """The enum holds exactly the ANS-1 lifecycle states."""
    assert {status.value for status in LifecycleStatus} == {
        "PENDING_VALIDATION",
        "PENDING_DNS",
        "PENDING_CERTS",
        "ACTIVE",
        "DEPRECATED",
        "REVOKED",
        "FAILED",
        "EXPIRED",
    }


def test_active_identity_passes() -> None:
    """An ``ACTIVE`` identity passes."""
    identity = _identity()
    client = StaticStatusClient({identity.fingerprint: LifecycleStatus.ACTIVE})

    asyncio.run(require_active(client, identity))


@pytest.mark.parametrize(
    "status", [status for status in LifecycleStatus if status is not LifecycleStatus.ACTIVE]
)
def test_every_other_status_is_rejected(status: LifecycleStatus) -> None:
    """Revoked, expired, pending and every other non-active status is rejected."""
    identity = _identity()

    assert _reason(StaticStatusClient({identity.fingerprint: status}), identity) is (
        RejectReason.STATUS_NOT_ACTIVE
    )


def test_unknown_identity_is_rejected() -> None:
    """An identity the client does not know fails closed."""
    assert _reason(StaticStatusClient({}), _identity()) is RejectReason.STATUS_UNAVAILABLE


def test_status_is_per_certificate() -> None:
    """Revoking one certificate does not revoke a renewal with the same key."""
    revoked, renewed = _identity(serial=1), _identity(serial=2)
    client = StaticStatusClient(
        {revoked.fingerprint: LifecycleStatus.REVOKED, renewed.fingerprint: LifecycleStatus.ACTIVE}
    )

    asyncio.run(require_active(client, renewed))
    assert _reason(client, revoked) is RejectReason.STATUS_NOT_ACTIVE


def test_static_client_copies_its_map() -> None:
    """Changing the caller's map after construction has no effect."""
    identity = _identity()
    statuses: dict[CertFingerprint, LifecycleStatus] = {
        identity.fingerprint: LifecycleStatus.REVOKED
    }
    client = StaticStatusClient(statuses)
    statuses[identity.fingerprint] = LifecycleStatus.ACTIVE

    assert _reason(client, identity) is RejectReason.STATUS_NOT_ACTIVE


def test_static_client_raises_unavailable_for_unknown() -> None:
    """The static client reports an unknown fingerprint as unavailable."""
    with pytest.raises(StatusUnavailableError):
        asyncio.run(StaticStatusClient({}).status(_identity()))
