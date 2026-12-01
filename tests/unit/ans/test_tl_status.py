"""Test the Transparency Log status client against the in-process mock ANS."""

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from cryptography import x509
from support.ans import API_KEY, MockAns, make_mock_ans, registration_body
from support.pki import ANS_NAME, NOW, make_key

from a2a_trust.ans.tl_status import StaticAgentIdResolver, TransparencyLogStatusClient
from a2a_trust.identity.certificates import (
    CertificateRejectedError,
    RejectReason,
    VerifiedIdentity,
    verify_identity_certificate,
)
from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.status import require_active
from a2a_trust.identity.trust_store import TrustStore

NAME = ANSName.parse(ANS_NAME)
AGENT_KEY = make_key(10)
AUTH = {"Authorization": f"Bearer {API_KEY}"}
BASE = "http://mock-ans"


def _asgi_client(mock: MockAns) -> httpx.AsyncClient:
    """Return an async client that calls the mock app in-process."""
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=mock.app), base_url=BASE)


async def _register_active(http: httpx.AsyncClient) -> tuple[str, x509.Certificate]:
    """Register, verify and fetch the certificate; return the agent id and certificate."""
    response = await http.post("/v2/ans/agents", json=registration_body(AGENT_KEY), headers=AUTH)
    agent_id = response.json()["agentId"]
    await http.post(f"/v2/ans/agents/{agent_id}/verify-acme", headers=AUTH)
    await http.post(f"/v2/ans/agents/{agent_id}/verify-dns", headers=AUTH)
    certs = await http.get(f"/v2/ans/agents/{agent_id}/certificates/identity", headers=AUTH)
    return agent_id, x509.load_pem_x509_certificate(certs.json()[0]["certificatePEM"].encode())


def _verify(mock: MockAns, cert: x509.Certificate) -> VerifiedIdentity:
    """Verify ``cert`` against the mock CA root."""
    return verify_identity_certificate([cert], TrustStore((mock.ca.root_certificate,)), NOW)


async def _reason(client: TransparencyLogStatusClient, identity: VerifiedIdentity) -> RejectReason:
    """Return why ``require_active`` rejects; fail the test if it passes."""
    with pytest.raises(CertificateRejectedError) as caught:
        await require_active(client, identity)
    return caught.value.reason


def test_issue_verify_revoke_then_verify_fails() -> None:
    """The end-to-end flow: an active identity passes, the same one fails after revocation."""

    async def scenario() -> None:
        """Run the flow against one mock ANS."""
        mock = make_mock_ans()
        async with _asgi_client(mock) as http:
            agent_id, cert = await _register_active(http)
            identity = _verify(mock, cert)
            client = TransparencyLogStatusClient(
                http, BASE, StaticAgentIdResolver({NAME: agent_id})
            )

            await require_active(client, identity)
            await http.post(
                f"/v2/ans/agents/{agent_id}/revoke", json={"reason": "KEY_COMPROMISE"}, headers=AUTH
            )
            assert await _reason(client, identity) is RejectReason.STATUS_NOT_ACTIVE

    asyncio.run(scenario())


def test_certificate_not_in_the_badge_is_not_attested() -> None:
    """A certificate the TL does not list fails, even with a valid chain and name."""

    async def scenario() -> None:
        """Issue a second certificate outside the RA flow and check it."""
        mock = make_mock_ans()
        async with _asgi_client(mock) as http:
            agent_id, _ = await _register_active(http)
            stray = mock.ca.issue_identity(build_identity_csr(AGENT_KEY, NAME), NAME)
            client = TransparencyLogStatusClient(
                http, BASE, StaticAgentIdResolver({NAME: agent_id})
            )

            assert await _reason(client, _verify(mock, stray)) is RejectReason.NOT_ATTESTED

    asyncio.run(scenario())


def test_badge_of_another_agent_is_not_attested() -> None:
    """A resolver that points at another agent's badge does not pass the identity."""

    async def scenario() -> None:
        """Register two agents and resolve the first name to the second id."""
        mock = make_mock_ans()
        async with _asgi_client(mock) as http:
            _, cert = await _register_active(http)
            other = registration_body(make_key(11), "ans://v1.0.0.billing.agents.example")
            other_id = (await http.post("/v2/ans/agents", json=other, headers=AUTH)).json()[
                "agentId"
            ]
            client = TransparencyLogStatusClient(
                http, BASE, StaticAgentIdResolver({NAME: other_id})
            )

            assert await _reason(client, _verify(mock, cert)) is RejectReason.NOT_ATTESTED

    asyncio.run(scenario())


def test_unknown_agent_is_unavailable() -> None:
    """No mapped id, or an id the TL does not know, fails closed."""

    async def scenario() -> None:
        """Check both kinds of unknown agent."""
        mock = make_mock_ans()
        async with _asgi_client(mock) as http:
            _, cert = await _register_active(http)
            identity = _verify(mock, cert)
            unmapped = TransparencyLogStatusClient(http, BASE, StaticAgentIdResolver({}))
            missing = TransparencyLogStatusClient(
                http, BASE, StaticAgentIdResolver({NAME: "agent-404"})
            )

            assert await _reason(unmapped, identity) is RejectReason.STATUS_UNAVAILABLE
            assert await _reason(missing, identity) is RejectReason.STATUS_UNAVAILABLE

    asyncio.run(scenario())


def _stub_identity() -> VerifiedIdentity:
    """Return an identity verified against a separate mock CA, for stubbed TL replies."""
    mock = make_mock_ans()
    return _verify(mock, mock.ca.issue_identity(build_identity_csr(AGENT_KEY, NAME), NAME))


def _badge(identity: VerifiedIdentity, **changes: Any) -> dict[str, Any]:
    """Return a well-formed ACTIVE badge for ``identity`` with ``changes`` applied."""
    badge: dict[str, Any] = {
        "agentId": "agent-1",
        "ansName": ANS_NAME,
        "status": "ACTIVE",
        "attestations": {"identityCerts": [{"fingerprint": str(identity.fingerprint)}]},
    }
    badge.update(changes)
    return badge


def _status_via(handler: Callable[[httpx.Request], httpx.Response]) -> RejectReason | None:
    """Run ``require_active`` against a stubbed TL; return the reason or ``None`` on pass."""
    identity = _stub_identity()

    async def scenario() -> RejectReason | None:
        """Check the identity through the stub transport."""
        stub = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        async with stub:
            client = TransparencyLogStatusClient(
                stub, BASE, StaticAgentIdResolver({NAME: "agent-1"})
            )
            try:
                await require_active(client, identity)
            except CertificateRejectedError as error:
                return error.reason
            return None

    return asyncio.run(scenario())


def test_stubbed_good_badge_passes() -> None:
    """The stub harness itself accepts a well-formed active badge."""
    identity = _stub_identity()

    assert _status_via(lambda _: httpx.Response(200, json=_badge(identity))) is None


def _attested(*entries: Any, status: str = "ACTIVE") -> bytes:
    """Return badge bytes with the given ``identityCerts`` entries."""
    body = {"status": status, "ansName": ANS_NAME, "attestations": {"identityCerts": list(entries)}}
    return json.dumps(body).encode()


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"[1, 2]",
        b'{"status": "ACTIVE"}',
        _attested(status="WARNING"),
        _attested({"fingerprint": 7}),
        _attested({"fingerprint": "SHA256:zz"}),
        _attested("not an object"),
        json.dumps({"status": "ACTIVE", "ansName": ANS_NAME, "attestations": []}).encode(),
        b"{" + b" " * (64 * 1024) + b"}",
    ],
)
def test_malformed_badge_is_unavailable(content: bytes) -> None:
    """Non-JSON, wrong shapes, unknown statuses and oversized badges fail closed."""
    reason = _status_via(lambda _: httpx.Response(200, content=content))

    assert reason is RejectReason.STATUS_UNAVAILABLE


@pytest.mark.parametrize("status_code", [301, 404, 500, 503])
def test_non_200_is_unavailable(status_code: int) -> None:
    """Any reply other than 200 fails closed."""
    identity = _stub_identity()

    reason = _status_via(lambda _: httpx.Response(status_code, json=_badge(identity)))

    assert reason is RejectReason.STATUS_UNAVAILABLE


def test_network_error_is_unavailable() -> None:
    """An unreachable TL fails closed."""

    def refuse(request: httpx.Request) -> httpx.Response:
        """Fail like a refused connection."""
        raise httpx.ConnectError("refused", request=request)

    assert _status_via(refuse) is RejectReason.STATUS_UNAVAILABLE


def test_agent_id_is_url_encoded() -> None:
    """An agent id cannot change the request path; it is sent as one encoded segment."""
    seen: list[bytes] = []

    def record(request: httpx.Request) -> httpx.Response:
        """Record the raw path and answer 404."""
        seen.append(request.url.raw_path)
        return httpx.Response(404)

    async def scenario() -> None:
        """Resolve to a hostile id and make one request."""
        async with httpx.AsyncClient(transport=httpx.MockTransport(record)) as stub:
            client = TransparencyLogStatusClient(
                stub, BASE, StaticAgentIdResolver({NAME: "../../admin?x=1"})
            )
            await _reason(client, _stub_identity())

    asyncio.run(scenario())

    assert seen == [b"/v1/agents/..%2F..%2Fadmin%3Fx%3D1"]


def test_fingerprint_compare_uses_parsed_values() -> None:
    """An upper-case fingerprint in the badge still matches."""
    identity = _stub_identity()
    upper = "SHA256:" + identity.fingerprint.digest.hex().upper()
    badge = _badge(identity, attestations={"identityCerts": [{"fingerprint": upper}]})

    assert CertFingerprint.parse(upper) == identity.fingerprint
    assert _status_via(lambda _: httpx.Response(200, content=json.dumps(badge))) is None
