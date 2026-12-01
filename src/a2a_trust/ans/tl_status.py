"""Status client that reads an agent's public badge from the ANS Transparency Log.

The badge is keyed by ``agentId``. An ``AgentIdResolver`` finds the id for an
ANSName: a static map now, a DNS ``_ans-badge`` lookup later. The client passes
an identity only if the badge names the same ANSName and attests the exact
certificate fingerprint. Every failure fails closed.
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
        return _status_if_attested(badge, identity)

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


def _status_if_attested(badge: Mapping[str, Any], identity: VerifiedIdentity) -> LifecycleStatus:
    """Check that the badge covers ``identity``; return its status."""
    try:
        status = LifecycleStatus(badge.get("status"))
        certs = badge["attestations"]["identityCerts"]
        fingerprints = [CertFingerprint.parse(entry["fingerprint"]) for entry in certs]
    except (ValueError, KeyError, TypeError, AttributeError, InvalidFingerprintError):
        raise StatusUnavailableError("malformed badge") from None
    if badge.get("ansName") != str(identity.ans_name):
        raise CertificateRejectedError(RejectReason.NOT_ATTESTED)
    if not any(fingerprint == identity.fingerprint for fingerprint in fingerprints):
        raise CertificateRejectedError(RejectReason.NOT_ATTESTED)
    return status
