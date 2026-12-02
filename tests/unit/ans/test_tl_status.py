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
        """Activate two agents and resolve the first name to the second id."""
        mock = make_mock_ans()
        async with _asgi_client(mock) as http:
            _, cert = await _register_active(http)
            other = registration_body(make_key(11), "ans://v1.0.0.billing.agents.example")
            other_id = (await http.post("/v2/ans/agents", json=other, headers=AUTH)).json()[
                "agentId"
            ]
            await http.post(f"/v2/ans/agents/{other_id}/verify-acme", headers=AUTH)
            await http.post(f"/v2/ans/agents/{other_id}/verify-dns", headers=AUTH)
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


AGENT_ID = "550e8400-e29b-41d4-a716-446655440000"


def _stub_identity() -> VerifiedIdentity:
    """Return an identity verified against a separate mock CA, for stubbed TL replies."""
    mock = make_mock_ans()
    return _verify(mock, mock.ca.issue_identity(build_identity_csr(AGENT_KEY, NAME), NAME))


def _envelope(event: Any, status: str) -> dict[str, Any]:
    """Wrap a producer event in the V2 ``TransparencyLog`` badge envelope."""
    return {
        "schemaVersion": "V2",
        "status": status,
        "signature": "tl-jws",
        "merkleProof": {"leafIndex": 0, "treeSize": 1, "leafHash": "", "rootHash": "", "path": []},
        "payload": {
            "logId": "0190a0f0-0000-7000-8000-000000000000",
            "producer": {"event": event, "keyId": "ra-key", "signature": "ra-jws"},
        },
    }


def _badge(
    identity: VerifiedIdentity,
    *,
    status: str = "ACTIVE",
    ans_id: str = AGENT_ID,
    ans_name: str = ANS_NAME,
    fingerprints: list[Any] | None = None,
) -> dict[str, Any]:
    """Return a V2 ``AGENT_REGISTERED`` badge that attests ``identity`` unless told otherwise."""
    listed = [str(identity.fingerprint)] if fingerprints is None else fingerprints
    event = {
        "ansId": ans_id,
        "ansName": ans_name,
        "eventType": "AGENT_REGISTERED",
        "agent": {"host": NAME.agent_host, "name": "Invoice", "version": NAME.version},
        "attestations": {"identityCerts": [{"fingerprint": f} for f in listed]},
    }
    return _envelope(event, status)


def _revoked_badge(ans_name: str = ANS_NAME) -> dict[str, Any]:
    """Return a V2 badge whose latest event is ``AGENT_REVOKED``, with no certificate list."""
    event = {
        "ansId": AGENT_ID,
        "ansName": ans_name,
        "eventType": "AGENT_REVOKED",
        "agent": {"host": NAME.agent_host, "name": "Invoice", "version": NAME.version},
        "revocationReasonCode": "KEY_COMPROMISE",
        "revokedAt": "2026-06-01T12:00:00Z",
    }
    return _envelope(event, "REVOKED")


def _status_via(
    handler: Callable[[httpx.Request], httpx.Response],
    identity: VerifiedIdentity | None = None,
) -> RejectReason | None:
    """Run ``require_active`` against a stubbed TL; return the reason or ``None`` on pass."""
    checked = identity or _stub_identity()

    async def scenario() -> RejectReason | None:
        """Check the identity through the stub transport."""
        stub = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        async with stub:
            client = TransparencyLogStatusClient(
                stub, BASE, StaticAgentIdResolver({NAME: AGENT_ID})
            )
            try:
                await require_active(client, checked)
            except CertificateRejectedError as error:
                return error.reason
            return None

    return asyncio.run(scenario())


def _serve(badge: dict[str, Any]) -> Callable[[httpx.Request], httpx.Response]:
    """Return a stub TL handler that answers every request with ``badge``."""
    return lambda _: httpx.Response(200, json=badge)


def test_accepts_the_ans1_worked_example_badge() -> None:
    """The ANS-1 A.1 example event passes, with its name and fingerprint set to ours."""
    identity = _stub_identity()
    event = {
        "ansId": AGENT_ID,
        "ansName": ANS_NAME,
        "eventType": "AGENT_REGISTERED",
        "agent": {"host": NAME.agent_host, "name": "Acme Support Agent", "version": "1.0.0"},
        "attestations": {
            "identityCerts": [
                {
                    "fingerprint": str(identity.fingerprint),
                    "type": "X509-OV-CLIENT",
                    "notAfter": "2026-10-05T18:00:00Z",
                }
            ],
            "serverCerts": [
                {
                    "fingerprint": "SHA256:" + "d2" * 32,
                    "type": "X509-DV-SERVER",
                    "notAfter": "2026-10-05T18:00:00Z",
                }
            ],
            "dnsRecordsProvisioned": [
                {"name": f"_ans.{NAME.agent_host}", "type": "TXT", "data": "v=ans1; p=a2a"}
            ],
            "domainValidation": "ACME-DNS-01",
        },
        "expiresAt": "2026-10-05T18:00:00Z",
        "issuedAt": "2026-04-05T18:00:00Z",
        "raId": "ans-ra-local",
        "timestamp": "2026-04-05T18:00:00Z",
    }

    assert _status_via(_serve(_envelope(event, "ACTIVE")), identity) is None


def test_warning_badge_passes_like_active() -> None:
    """WARNING (live, near expiry) passes when the badge attests the certificate."""
    identity = _stub_identity()

    assert _status_via(_serve(_badge(identity, status="WARNING")), identity) is None


def test_warning_badge_still_needs_the_fingerprint() -> None:
    """WARNING without the certificate's fingerprint is not attested."""
    identity = _stub_identity()
    badge = _badge(identity, status="WARNING", fingerprints=[])

    assert _status_via(_serve(badge), identity) is RejectReason.NOT_ATTESTED


def test_revoked_badge_without_certificates_is_not_active() -> None:
    """The latest event after revocation has no certificate list; it is still a revocation."""
    assert _status_via(_serve(_revoked_badge())) is RejectReason.STATUS_NOT_ACTIVE


@pytest.mark.parametrize("status", ["REVOKED", "EXPIRED", "DEPRECATED"])
def test_terminal_or_deprecated_badge_is_not_active(status: str) -> None:
    """Badge statuses other than ACTIVE and WARNING never pass."""
    identity = _stub_identity()

    assert _status_via(_serve(_badge(identity, status=status)), identity) is (
        RejectReason.STATUS_NOT_ACTIVE
    )


def test_badge_for_another_agent_id_is_not_attested() -> None:
    """A badge whose ``ansId`` is not the requested agent does not pass."""
    identity = _stub_identity()
    badge = _badge(identity, ans_id="11111111-1111-1111-1111-111111111111")

    assert _status_via(_serve(badge), identity) is RejectReason.NOT_ATTESTED


def test_badge_for_another_name_is_not_attested_even_when_revoked() -> None:
    """The ANSName is checked before the status."""
    badge = _revoked_badge(ans_name="ans://v1.0.0.billing.agents.example")

    assert _status_via(_serve(badge)) is RejectReason.NOT_ATTESTED


def test_active_badge_without_the_fingerprint_is_not_attested() -> None:
    """An active badge that lists only other certificates does not pass."""
    identity = _stub_identity()
    badge = _badge(identity, fingerprints=["SHA256:" + "00" * 32])

    assert _status_via(_serve(badge), identity) is RejectReason.NOT_ATTESTED


def test_fingerprint_compare_uses_parsed_values() -> None:
    """An upper-case fingerprint in the badge still matches."""
    identity = _stub_identity()
    upper = "SHA256:" + identity.fingerprint.digest.hex().upper()

    assert CertFingerprint.parse(upper) == identity.fingerprint
    assert _status_via(_serve(_badge(identity, fingerprints=[upper])), identity) is None


def _without_event() -> bytes:
    """Return an active V2 envelope whose ``payload`` has no producer event."""
    badge = _envelope({}, "ACTIVE")
    badge["payload"] = {"logId": "x"}
    return json.dumps(badge).encode()


def _with_entries(*entries: Any, status: str = "ACTIVE") -> bytes:
    """Return V2 badge bytes whose ``identityCerts`` entries are ``entries`` verbatim."""
    badge = _badge(_stub_identity(), status=status)
    badge["payload"]["producer"]["event"]["attestations"]["identityCerts"] = list(entries)
    return json.dumps(badge).encode()


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"[1, 2]",
        b'{"status": "ACTIVE"}',
        _without_event(),
        json.dumps(_envelope("not an object", "ACTIVE")).encode(),
        _with_entries(status="VERIFIED"),
        _with_entries(status="BOGUS"),
        _with_entries({"fingerprint": 7}),
        _with_entries({"fingerprint": "SHA256:zz"}),
        _with_entries("not an object"),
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
