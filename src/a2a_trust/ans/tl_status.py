"""Status client that reads an agent's public badge from the ANS Transparency Log.

The badge is the V2 ``TransparencyLog`` envelope of the agent's latest event
(``api-spec-tl-v2.yaml``, ``GET /v1/agents/{agentId}``). The event sits at
``payload.producer.event`` and carries ``ansId``, ``ansName`` and, for
``AGENT_REGISTERED``, ``attestations.identityCerts[].fingerprint``.

An ``AgentIdResolver`` finds the ``agentId`` for an ANSName: a static map now, a
DNS ``_ans-badge`` lookup later. The client checks, in order: the event is for the
requested agent and ANSName; the status is live (``ACTIVE`` or ``WARNING``);
the event attests the exact certificate fingerprint. Every failure fails closed.

The TL signature and Merkle proof in the badge are not checked yet (TODO "Later").
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Protocol
from urllib.parse import quote

import httpx

from a2a_trust.identity.certificates import (
    CertificateRejectedError,
    RejectReason,
    VerifiedIdentity,
)
from a2a_trust.identity.fingerprint import CertFingerprint, InvalidFingerprintError
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.status import LifecycleStatus, StatusUnavailableError

MAX_BADGE_BYTES = 64 * 1024

# Badge statuses (TransparencyLog.status) mapped to lifecycle statuses. WARNING is
# an ACTIVE agent near its sealed ``expiresAt`` (ANS-1 section 7.3); it is live.
# VERIFIED belongs to identity badges, so it is absent and fails as unknown.
_BADGE_STATUS = {
    "ACTIVE": LifecycleStatus.ACTIVE,
    "WARNING": LifecycleStatus.ACTIVE,
    "DEPRECATED": LifecycleStatus.DEPRECATED,
    "EXPIRED": LifecycleStatus.EXPIRED,
    "REVOKED": LifecycleStatus.REVOKED,
}


class AgentIdResolver(Protocol):
    """Strategy that finds the ANS ``agentId`` of an ANSName."""

    async def resolve(self, ans_name: ANSName) -> str:
        """Return the ``agentId``.

        Raises:
            StatusUnavailableError: If the id cannot be found.
        """
        ...


class StaticAgentIdResolver:
    """Resolve agent ids from a fixed map, for tests and the local PoC."""

    def __init__(self, ids: Mapping[ANSName, str]) -> None:
        """Copy ``ids``, so later changes to the caller's map have no effect."""
        self._ids = MappingProxyType(dict(ids))

    async def resolve(self, ans_name: ANSName) -> str:
        """Return the mapped id.

        Raises:
            StatusUnavailableError: If ``ans_name`` is not in the map.
        """
        try:
            return self._ids[ans_name]
        except KeyError:
            raise StatusUnavailableError("unknown agent") from None


class TransparencyLogStatusClient:
    """Look up lifecycle status in the TL badge (``GET /v1/agents/{agentId}``)."""

    def __init__(self, http: httpx.AsyncClient, base_url: str, resolver: AgentIdResolver) -> None:
        """Use ``http`` to reach the TL at ``base_url``; the caller owns the client."""
        self._http = http
        self._base_url = base_url.rstrip("/")
        self._resolver = resolver

    async def status(self, identity: VerifiedIdentity) -> LifecycleStatus:
        """Return the badge status if the badge attests ``identity``'s certificate.

        Raises:
            StatusUnavailableError: If the TL cannot be reached or its answer is unusable.
            CertificateRejectedError: ``NOT_ATTESTED`` if the badge names another
                ANSName or does not list the certificate's fingerprint.
        """
        agent_id = await self._resolver.resolve(identity.ans_name)
        badge = await self._fetch_badge(agent_id)
        return _status_if_attested(badge, agent_id, identity)

    async def _fetch_badge(self, agent_id: str) -> dict[str, Any]:
        """GET the badge and return it as a JSON object."""
        url = f"{self._base_url}/v1/agents/{quote(agent_id, safe='')}"
        try:
            response = await self._http.get(url)
        except httpx.HTTPError:
            raise StatusUnavailableError("transparency log unreachable") from None
        if response.status_code != 200 or len(response.content) > MAX_BADGE_BYTES:
            raise StatusUnavailableError("no usable badge")
        try:
            badge = json.loads(response.content)
        except ValueError:
            raise StatusUnavailableError("badge is not JSON") from None
        if not isinstance(badge, dict):
            raise StatusUnavailableError("badge is not an object")
        return badge


def _status_if_attested(
    badge: Mapping[str, Any], agent_id: str, identity: VerifiedIdentity
) -> LifecycleStatus:
    """Check that the badge's latest event covers ``identity``; return the mapped status."""
    try:
        status = _BADGE_STATUS[badge["status"]]
        event = badge["payload"]["producer"]["event"]
        ans_id, ans_name = event["ansId"], event["ansName"]
    except (KeyError, TypeError):
        raise StatusUnavailableError("malformed badge") from None
    if ans_id != agent_id or ans_name != str(identity.ans_name):
        raise CertificateRejectedError(RejectReason.NOT_ATTESTED)
    if status is not LifecycleStatus.ACTIVE:
        return status
    if identity.fingerprint not in _attested_fingerprints(event):
        raise CertificateRejectedError(RejectReason.NOT_ATTESTED)
    return status


def _attested_fingerprints(event: Mapping[str, Any]) -> list[CertFingerprint]:
    """Return the identity certificate fingerprints an ``AGENT_REGISTERED`` event attests."""
    try:
        entries = event["attestations"]["identityCerts"]
        return [CertFingerprint.parse(entry["fingerprint"]) for entry in entries]
    except (KeyError, TypeError, AttributeError, InvalidFingerprintError):
        raise StatusUnavailableError("malformed badge") from None
