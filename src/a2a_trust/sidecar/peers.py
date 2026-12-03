"""Find and verify peers from their card, their identity certificate and their ANS status.

Only peers named in the config are ever contacted. A peer passes when:

1. its card declares the a2a-trust extension for the configured agent host;
2. the card's ``certUrl`` and ``ledgerUrl`` are on the configured peer origin;
3. the certificate at ``certUrl`` verifies against the trust store and names the
   card's ANSName;
4. the status client reports the certificate ``ACTIVE``.

A verified peer is cached and checked again after ``recheck_ms``. Every failure
fails closed.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from a2a_trust.extension import ExtensionError, TrustParams, read_params
from a2a_trust.identity.certificates import (
    CertificateRejectedError,
    VerifiedIdentity,
    load_pem_chain,
    verify_identity_certificate,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.status import StatusClient, StatusUnavailableError, require_active
from a2a_trust.identity.trust_store import TrustStore
from a2a_trust.ledger.log import Clock

CARD_PATH = "/.well-known/agent-card.json"
MAX_CARD_BYTES = 64 * 1024
MAX_CERT_BYTES = 32 * 1024
RECHECK_MS = 60_000


class PeerRejectedError(Exception):
    """Raised when a peer is unknown or fails verification. ``reason`` is safe to log."""

    def __init__(self, reason: str) -> None:
        """Keep a short, payload-free ``reason``."""
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Peer:
    """A peer that passed every check at ``checked_ms``."""

    host: str
    base_url: str
    params: TrustParams
    identity: VerifiedIdentity
    checked_ms: int
    card: Mapping[str, Any]
    """The peer's card as it published it; untrusted apart from the checked params."""


class CardAgentIds:
    """Resolve ANS agent ids from the cards of verified peers (an ``AgentIdResolver``)."""

    def __init__(self) -> None:
        """Start with no known ids."""
        self._ids: dict[ANSName, str] = {}

    def learn(self, params: TrustParams) -> None:
        """Remember the agent id a peer card published."""
        self._ids[params.ans_name] = params.agent_id

    async def resolve(self, ans_name: ANSName) -> str:
        """Return the id from the peer's card.

        Raises:
            StatusUnavailableError: If no card named ``ans_name``.
        """
        try:
            return self._ids[ans_name]
        except KeyError:
            raise StatusUnavailableError("unknown agent") from None


class PeerDirectory:
    """Verify configured peers on demand and cache the result."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        peers: Mapping[str, str],
        trust_store: TrustStore,
        status: StatusClient,
        agent_ids: CardAgentIds,
        clock: Clock,
        recheck_ms: int = RECHECK_MS,
    ) -> None:
        """Use ``http`` to reach the peers in ``peers`` (agent host to base URL)."""
        self._http = http
        self._urls = dict(peers)
        self._trust = trust_store
        self._status = status
        self._agent_ids = agent_ids
        self._clock = clock
        self._recheck_ms = recheck_ms
        self._cache: dict[str, Peer] = {}

    def knows(self, host: str) -> bool:
        """Return whether ``host`` is a configured peer."""
        return host in self._urls

    def base_url(self, host: str) -> str:
        """Return the configured base URL of a peer.

        Raises:
            PeerRejectedError: If ``host`` is not configured.
        """
        if host not in self._urls:
            raise PeerRejectedError("unknown peer")
        return self._urls[host]

    async def get(self, host: str, cert: CertFingerprint | None = None) -> Peer:
        """Return the verified peer, checking it again if stale or if ``cert`` differs.

        Raises:
            PeerRejectedError: If the peer is unknown or fails a check.
        """
        cached = self._cache.get(host)
        fresh = cached is not None and self._clock() - cached.checked_ms < self._recheck_ms
        if cached is not None and fresh and (cert is None or cached.identity.fingerprint == cert):
            return cached
        self._cache.pop(host, None)
        peer = await self._verify(host)
        if cert is not None and peer.identity.fingerprint != cert:
            raise PeerRejectedError("certificate does not match the envelope")
        self._cache[host] = peer
        return peer

    async def _verify(self, host: str) -> Peer:
        """Run every check on ``host`` and return the verified peer."""
        base_url = self.base_url(host)
        try:
            card = json.loads(await self._fetch(base_url + CARD_PATH, MAX_CARD_BYTES))
            params = read_params(card)
        except (ValueError, ExtensionError) as exc:
            raise PeerRejectedError("card is invalid") from exc
        if params.ans_name.agent_host != host:
            raise PeerRejectedError("card names another agent")
        if not (
            _same_origin(params.cert_url, base_url) and _same_origin(params.ledger_url, base_url)
        ):
            raise PeerRejectedError("card points outside the peer's origin")
        identity = await self._identity(params)
        self._agent_ids.learn(params)
        try:
            await require_active(self._status, identity)
        except CertificateRejectedError as exc:
            raise PeerRejectedError(f"status check failed: {exc.reason.value}") from exc
        return Peer(host, base_url, params, identity, self._clock(), card)

    async def _identity(self, params: TrustParams) -> VerifiedIdentity:
        """Fetch and verify the certificate the card points to."""
        now = datetime.fromtimestamp(self._clock() / 1000, UTC)
        try:
            chain = load_pem_chain(await self._fetch(params.cert_url, MAX_CERT_BYTES))
            identity = verify_identity_certificate(chain, self._trust, now)
        except CertificateRejectedError as exc:
            raise PeerRejectedError(f"certificate rejected: {exc.reason.value}") from exc
        if identity.ans_name != params.ans_name:
            raise PeerRejectedError("certificate names another agent")
        return identity

    async def _fetch(self, url: str, limit: int) -> bytes:
        """GET ``url`` and return its body, refusing errors and bodies over ``limit``."""
        try:
            async with self._http.stream("GET", url) as response:
                if response.status_code != 200:
                    raise PeerRejectedError(f"GET failed with {response.status_code}")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > limit:
                        raise PeerRejectedError("response too large")
                return bytes(body)
        except httpx.HTTPError as exc:
            raise PeerRejectedError("peer unreachable") from exc


def _same_origin(url: str, base_url: str) -> bool:
    """Return whether ``url`` has the scheme, host and port of ``base_url``."""
    a, b = urlsplit(url), urlsplit(base_url)
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)
