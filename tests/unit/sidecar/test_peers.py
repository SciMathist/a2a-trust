"""Test verifying peers from their card, certificate and status."""

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from support.agents import TRUST, A, B
from support.clock import FakeClock
from support.pki import NOW

from a2a_trust.extension import TrustParams, declare
from a2a_trust.identity.status import LifecycleStatus, StaticStatusClient
from a2a_trust.sidecar.peers import CardAgentIds, PeerDirectory, PeerRejectedError

HOST = "beta.agents.example"
BASE = "http://127.0.0.1:9201"
PARAMS = TrustParams(B.name, "agent-b", f"{BASE}/a2a-trust/cert.pem", f"{BASE}/a2a-trust/ledger")
CARD = declare({"name": "beta", "capabilities": {}}, PARAMS, BASE)
ACTIVE = StaticStatusClient({B.fingerprint: LifecycleStatus.ACTIVE})

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    """Run the async tests on asyncio only."""
    return "asyncio"


def _server(
    card: Any = CARD, cert: bytes = B.identity.certificate.public_bytes(Encoding.PEM)
) -> Callable[[httpx.Request], httpx.Response]:
    """Return a handler that serves ``card`` and ``cert`` and counts requests."""

    def handle(request: httpx.Request) -> httpx.Response:
        """Serve the card and the certificate."""
        handle.calls += 1  # type: ignore[attr-defined]
        if request.url.path == "/.well-known/agent-card.json":
            return httpx.Response(200, content=json.dumps(card).encode())
        if request.url.path == "/a2a-trust/cert.pem":
            return httpx.Response(200, content=cert)
        return httpx.Response(404)

    handle.calls = 0  # type: ignore[attr-defined]
    return handle


def _directory(
    handler: Callable[[httpx.Request], httpx.Response],
    status: StaticStatusClient = ACTIVE,
    clock: FakeClock | None = None,
) -> PeerDirectory:
    """Build a directory that knows only ``HOST``."""
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    clock = clock or FakeClock(int(NOW.timestamp() * 1000))
    return PeerDirectory(http, {HOST: BASE}, TRUST, status, CardAgentIds(), clock)


async def test_valid_peer_is_verified_and_cached() -> None:
    """A good peer passes; a second lookup uses the cache."""
    handler = _server()
    directory = _directory(handler)

    peer = await directory.get(HOST)
    again = await directory.get(HOST, B.fingerprint)

    assert peer.identity.ans_name == B.name
    assert peer.params == PARAMS
    assert again is peer
    assert handler.calls == 2  # type: ignore[attr-defined]


async def test_stale_peer_is_checked_again() -> None:
    """After the recheck interval the peer is verified again."""
    handler = _server()
    clock = FakeClock(int(NOW.timestamp() * 1000))
    directory = _directory(handler, clock=clock)
    await directory.get(HOST)

    clock.advance(60_000)
    await directory.get(HOST)

    assert handler.calls == 4  # type: ignore[attr-defined]


async def test_agent_ids_come_from_the_card() -> None:
    """The card's agentId is offered to the TL status client."""
    ids = CardAgentIds()
    http = httpx.AsyncClient(transport=httpx.MockTransport(_server()))
    directory = PeerDirectory(
        http, {HOST: BASE}, TRUST, ACTIVE, ids, FakeClock(int(NOW.timestamp() * 1000))
    )

    await directory.get(HOST)

    assert await ids.resolve(B.name) == "agent-b"


def _card_with(**params: str) -> dict[str, Any]:
    """Return the peer card with some extension parameters changed."""
    changed = TrustParams(**{**PARAMS.__dict__, **params})
    return declare({"capabilities": {}}, changed, BASE)


@pytest.mark.parametrize(
    ("handler", "status"),
    [
        (_server(card=["not", "a", "card"]), ACTIVE),
        (_server(card={"capabilities": {"extensions": []}}), ACTIVE),
        (_server(card=_card_with(ans_name=A.name)), ACTIVE),
        (_server(card=_card_with(cert_url="http://evil.example/cert.pem")), ACTIVE),
        (_server(card=_card_with(ledger_url="http://127.0.0.1:1/ledger")), ACTIVE),
        (_server(cert=A.identity.certificate.public_bytes(Encoding.PEM)), ACTIVE),
        (_server(cert=b"not pem"), ACTIVE),
        (_server(cert=b"x" * 40_000), ACTIVE),
        (_server(), StaticStatusClient({B.fingerprint: LifecycleStatus.REVOKED})),
        (_server(), StaticStatusClient({})),
        (lambda request: httpx.Response(500), ACTIVE),
    ],
)
async def test_bad_peers_are_rejected(
    handler: Callable[[httpx.Request], httpx.Response], status: StaticStatusClient
) -> None:
    """Each failed check rejects the peer."""
    with pytest.raises(PeerRejectedError):
        await _directory(handler, status).get(HOST)


async def test_unreachable_peer_is_rejected() -> None:
    """A network error rejects the peer."""

    def fail(request: httpx.Request) -> httpx.Response:
        """Fail like a closed port."""
        raise httpx.ConnectError("refused")

    with pytest.raises(PeerRejectedError, match="unreachable"):
        await _directory(fail).get(HOST)


async def test_unknown_peer_is_rejected_without_a_request() -> None:
    """A host that is not configured is never contacted."""
    handler = _server()

    with pytest.raises(PeerRejectedError, match="unknown"):
        await _directory(handler).get("gamma.agents.example")
    assert handler.calls == 0  # type: ignore[attr-defined]


async def test_envelope_with_another_certificate_is_rejected() -> None:
    """If the envelope names a certificate the peer does not publish, it fails after one recheck."""
    handler = _server()
    directory = _directory(handler)
    await directory.get(HOST)

    with pytest.raises(PeerRejectedError, match="does not match"):
        await directory.get(HOST, A.fingerprint)
    assert handler.calls == 4  # type: ignore[attr-defined]
