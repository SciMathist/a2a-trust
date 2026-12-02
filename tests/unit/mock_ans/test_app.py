"""Test the mock ANS HTTP routes in-process."""

from typing import Any

import pytest
from cryptography import x509
from starlette.testclient import TestClient
from support.ans import API_KEY, OTHER_API_KEY, make_mock_ans, registration_body
from support.pki import NOW

from a2a_trust.identity.certificates import verify_identity_certificate
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.trust_store import TrustStore
from mock_ans.app import MAX_BODY_BYTES

AUTH = {"Authorization": f"Bearer {API_KEY}"}
OTHER_AUTH = {"Authorization": f"Bearer {OTHER_API_KEY}"}


@pytest.fixture
def client() -> TestClient:
    """Return a test client for a fresh mock ANS."""
    return TestClient(make_mock_ans().app)


def _activate(client: TestClient) -> str:
    """Register and verify an agent; return its id."""
    agent_id = client.post("/v2/ans/agents", json=registration_body(), headers=AUTH).json()[
        "agentId"
    ]
    client.post(f"/v2/ans/agents/{agent_id}/verify-acme", headers=AUTH)
    client.post(f"/v2/ans/agents/{agent_id}/verify-dns", headers=AUTH)
    return agent_id


def test_register_returns_registration_pending(client: TestClient) -> None:
    """Registration answers 202 with the agent id, status and ANSName."""
    response = client.post("/v2/ans/agents", json=registration_body(), headers=AUTH)

    assert response.status_code == 202
    assert response.json()["agentId"] == "agent-1"
    assert response.json()["status"] == "PENDING_VALIDATION"
    assert response.json()["ansName"] == "ans://v1.0.0.invoice.agents.example"


def test_full_flow_issues_a_verifiable_certificate(client: TestClient) -> None:
    """After both steps the agent is ACTIVE and its certificate verifies."""
    agent_id = _activate(client)

    details = client.get(f"/v2/ans/agents/{agent_id}", headers=AUTH).json()
    certs = client.get(f"/v2/ans/agents/{agent_id}/certificates/identity", headers=AUTH).json()

    assert details["agentStatus"] == "ACTIVE"
    leaf = x509.load_pem_x509_certificate(certs[0]["certificatePEM"].encode())
    root = x509.load_pem_x509_certificate(certs[0]["chainPEM"].encode())
    assert verify_identity_certificate([leaf], TrustStore((root,)), NOW)


def test_badge_is_public_and_lists_fingerprints(client: TestClient) -> None:
    """The TL badge needs no key and attests the issued certificate's fingerprint."""
    agent_id = _activate(client)
    pem = client.get(f"/v2/ans/agents/{agent_id}/certificates/identity", headers=AUTH).json()[0][
        "certificatePEM"
    ]

    badge = client.get(f"/v1/agents/{agent_id}").json()

    event = badge["payload"]["producer"]["event"]
    assert badge["schemaVersion"] == "V2"
    assert badge["status"] == "ACTIVE"
    assert event["eventType"] == "AGENT_REGISTERED"
    assert event["ansId"] == agent_id
    assert event["ansName"] == "ans://v1.0.0.invoice.agents.example"
    assert event["agent"] == {
        "host": "invoice.agents.example",
        "name": "Invoice Specialist",
        "version": "1.0.0",
    }
    fingerprint = str(CertFingerprint.of(x509.load_pem_x509_certificate(pem.encode())))
    assert event["attestations"]["identityCerts"][0]["fingerprint"] == fingerprint


def test_revoke_shows_in_the_badge(client: TestClient) -> None:
    """After revocation the public badge reports REVOKED."""
    agent_id = _activate(client)

    response = client.post(
        f"/v2/ans/agents/{agent_id}/revoke", json={"reason": "KEY_COMPROMISE"}, headers=AUTH
    )

    assert response.json()["status"] == "REVOKED"
    assert response.json()["reason"] == "KEY_COMPROMISE"
    badge = client.get(f"/v1/agents/{agent_id}").json()
    event = badge["payload"]["producer"]["event"]
    assert badge["status"] == "REVOKED"
    assert event["eventType"] == "AGENT_REVOKED"
    assert event["revocationReasonCode"] == "KEY_COMPROMISE"
    assert "attestations" not in event


@pytest.mark.parametrize("steps", [(), ("verify-acme",)])
def test_pending_agent_has_no_badge(client: TestClient, steps: tuple[str, ...]) -> None:
    """The TL has no event until activation, so a pending agent's badge is 404."""
    agent_id = client.post("/v2/ans/agents", json=registration_body(), headers=AUTH).json()[
        "agentId"
    ]
    for step in steps:
        client.post(f"/v2/ans/agents/{agent_id}/{step}", headers=AUTH)

    assert client.get(f"/v1/agents/{agent_id}").status_code == 404


@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": API_KEY}]
)
def test_ra_routes_need_a_valid_bearer_key(client: TestClient, headers: dict[str, str]) -> None:
    """A missing, unknown or non-bearer key gets 401."""
    response = client.post("/v2/ans/agents", json=registration_body(), headers=headers)

    assert response.status_code == 401
    assert response.json() == {"code": "UNAUTHORIZED"}


def test_other_owner_gets_404_on_read_and_403_on_revoke(client: TestClient) -> None:
    """Reads hide other owners' agents; actions on them are forbidden."""
    agent_id = _activate(client)

    assert client.get(f"/v2/ans/agents/{agent_id}", headers=OTHER_AUTH).status_code == 404
    revoke = client.post(
        f"/v2/ans/agents/{agent_id}/revoke", json={"reason": "SUPERSEDED"}, headers=OTHER_AUTH
    )
    assert revoke.status_code == 403


def test_duplicate_name_is_409(client: TestClient) -> None:
    """A second live registration of one ANSName conflicts."""
    client.post("/v2/ans/agents", json=registration_body(), headers=AUTH)

    response = client.post("/v2/ans/agents", json=registration_body(), headers=AUTH)

    assert response.status_code == 409
    assert response.json() == {"code": "ANS_NAME_TAKEN"}


def test_bad_csr_is_400_with_reason(client: TestClient) -> None:
    """A CSR for another ANSName is refused with the CSR reason code."""
    body = registration_body(ans_name="ans://v2.0.0.invoice.agents.example")
    body["version"] = "1.0.0"

    response = client.post("/v2/ans/agents", json=body, headers=AUTH)

    assert response.status_code == 400
    assert response.json() == {"code": "INVALID_SUBJECT_ALT_NAME"}


def _mutated(**changes: Any) -> dict[str, Any]:
    """Return a registration body with ``changes`` applied; ``None`` removes a key."""
    body = registration_body()
    for key, value in changes.items():
        if value is None:
            body.pop(key)
        else:
            body[key] = value
    return body


@pytest.mark.parametrize(
    "body",
    [
        _mutated(version="1.0"),
        _mutated(version="01.0.0"),
        _mutated(version=None),
        _mutated(agentHost="Invoice.Agents.Example"),
        _mutated(agentDisplayName=""),
        _mutated(agentDisplayName="x" * 65),
        _mutated(endpoints=[]),
        _mutated(endpoints=[{"protocol": "SMTP", "agentUrl": "https://invoice.agents.example/"}]),
        _mutated(endpoints=[{"protocol": "A2A", "agentUrl": "https://elsewhere.example/"}]),
        _mutated(identityCsrPEM="not a csr"),
        _mutated(identityCsrPEM=42),
        [1, 2, 3],
    ],
)
def test_malformed_registration_is_400(client: TestClient, body: Any) -> None:
    """Each malformed field gets 400 INVALID_REQUEST and nothing is stored."""
    response = client.post("/v2/ans/agents", json=body, headers=AUTH)

    assert response.status_code == 400
    assert response.json() == {"code": "INVALID_REQUEST"}


def test_oversized_body_is_400(client: TestClient) -> None:
    """A body over the size limit is refused without being parsed."""
    response = client.post("/v2/ans/agents", content=b"x" * (MAX_BODY_BYTES + 1), headers=AUTH)

    assert response.status_code == 400


@pytest.mark.parametrize(
    "body", [{}, {"reason": "BORED"}, {"reason": "SUPERSEDED", "comments": "x" * 201}]
)
def test_bad_revocation_is_400(client: TestClient, body: dict[str, Any]) -> None:
    """A revocation needs a reason from the enum and short comments."""
    agent_id = _activate(client)

    response = client.post(f"/v2/ans/agents/{agent_id}/revoke", json=body, headers=AUTH)

    assert response.status_code == 400


def test_unknown_badge_is_404(client: TestClient) -> None:
    """The badge of an unknown agent is not found."""
    assert client.get("/v1/agents/agent-404").status_code == 404
