"""Check an identity's ANS lifecycle status. Only ``ACTIVE`` passes, and failures fail closed."""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from types import MappingProxyType
from typing import Protocol

from .certificates import CertificateRejectedError, RejectReason, VerifiedIdentity
from .fingerprint import CertFingerprint


class LifecycleStatus(Enum):
    """Registration states, named as in ANS-1 section 3."""

    PENDING_VALIDATION = "PENDING_VALIDATION"
    PENDING_DNS = "PENDING_DNS"
    PENDING_CERTS = "PENDING_CERTS"
    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"


class StatusUnavailableError(Exception):
    """Raised by a status client that cannot give an answer for an identity."""


class StatusClient(Protocol):
    """Strategy that looks up the lifecycle status of a verified identity.

    An implementation raises ``StatusUnavailableError`` for every failure it can
    detect (unknown identity, network error, bad response). It never guesses.
    """

    async def status(self, identity: VerifiedIdentity) -> LifecycleStatus:
        """Return the current status of ``identity``'s registration and certificate."""
        ...


async def require_active(client: StatusClient, identity: VerifiedIdentity) -> None:
    """Pass only if ``client`` reports ``identity`` as ``ACTIVE``.

    Raises:
        CertificateRejectedError: ``STATUS_UNAVAILABLE`` if the client has no answer,
            ``STATUS_NOT_ACTIVE`` for any status other than ``ACTIVE``.
    """
    try:
        status = await client.status(identity)
    except StatusUnavailableError:
        raise CertificateRejectedError(RejectReason.STATUS_UNAVAILABLE) from None
    if status is not LifecycleStatus.ACTIVE:
        raise CertificateRejectedError(RejectReason.STATUS_NOT_ACTIVE)


class StaticStatusClient:
    """Status client backed by a fixed fingerprint-to-status map, for tests and offline use."""

    def __init__(self, statuses: Mapping[CertFingerprint, LifecycleStatus]) -> None:
        """Copy ``statuses``, so later changes to the caller's map have no effect."""
        self._statuses = MappingProxyType(dict(statuses))

    async def status(self, identity: VerifiedIdentity) -> LifecycleStatus:
        """Return the stored status for the identity's certificate fingerprint.

        Raises:
            StatusUnavailableError: If the fingerprint is not in the map.
        """
        try:
            return self._statuses[identity.fingerprint]
        except KeyError:
            raise StatusUnavailableError("unknown certificate") from None
