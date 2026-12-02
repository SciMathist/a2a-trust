"""HTTP adapter for the mock ANS: a subset of the RA v2 API and the public TL badge route.

RA routes (bearer key required): ``POST /v2/ans/agents``,
``POST /v2/ans/agents/{agentId}/verify-acme``, ``.../verify-dns``,
``GET /v2/ans/agents/{agentId}``, ``GET .../certificates/identity``,
``POST .../revoke``. TL route (public): ``GET /v1/agents/{agentId}``.

Every handler is async, so the registry is used from the event loop's thread only.
"""

from __future__ import annotations

import hmac
import json
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName, InvalidANSNameError

from .ca import CsrRejectedError
from .registry import (
    Endpoint,
    EndpointProtocol,
    Registration,
    Registry,
    RegistryError,
    RegistryErrorCode,
    RevocationReason,
)

MAX_BODY_BYTES = 64 * 1024
MAX_DISPLAY_NAME = 64
MAX_COMMENTS = 200
MOCK_RA_ID = "mock-ans"
UNSIGNED = "mock-unsigned"
# Type token from the ANS-1 worked example; the spec gives no full list of types.
IDENTITY_CERT_TYPE = "X509-OV-CLIENT"
_VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", re.ASCII)
_STATUS_BY_CODE = {
    RegistryErrorCode.NOT_FOUND: 404,
    RegistryErrorCode.FORBIDDEN: 403,
    RegistryErrorCode.ANS_NAME_TAKEN: 409,
    RegistryErrorCode.AGENT_HOST_TAKEN: 409,
    RegistryErrorCode.INVALID_STATE: 409,
    RegistryErrorCode.CANNOT_CANCEL: 409,
}

Handler = Callable[[Request], Awaitable[JSONResponse]]


class BadRequestError(Exception):
    """Raised when a request body is missing, too large or malformed."""


def create_app(
    registry: Registry, root_certificate: x509.Certificate, api_keys: Mapping[str, str]
) -> Starlette:
    """Build the mock ANS app.

    Args:
        registry: Holds the registrations.
        root_certificate: The CA root, returned as the chain of issued certificates.
        api_keys: Maps each bearer key to the owner it authenticates.
    """
    owners = dict(api_keys)
    root_pem = root_certificate.public_bytes(Encoding.PEM).decode("ascii")

    def owner_of(request: Request) -> str | None:
        """Return the owner for the request's bearer key, comparing in constant time."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        found = None
        for key, owner in owners.items():
            if hmac.compare_digest(key.encode("utf-8"), token.encode("utf-8")):
                found = owner
        return found

    def ra(handler: Callable[[Request, str], Awaitable[JSONResponse]]) -> Handler:
        """Wrap an RA handler with authentication and error mapping."""

        async def endpoint(request: Request) -> JSONResponse:
            """Authenticate, run the handler, and map errors to fixed codes."""
            owner = owner_of(request)
            if owner is None:
                return _error(401, "UNAUTHORIZED")
            try:
                return await handler(request, owner)
            except RegistryError as error:
                return _error(_STATUS_BY_CODE[error.code], error.code.value)
            except CsrRejectedError as error:
                return _error(400, error.reason.value)
            except BadRequestError:
                return _error(400, "INVALID_REQUEST")

        return endpoint

    async def register(request: Request, owner: str) -> JSONResponse:
        """Create a registration and return ``RegistrationPending``."""
        body = await _json_body(request)
        ans_name = _ans_name(body)
        csr_pem = _optional_str(body, "identityCsrPEM")
        try:
            registration = registry.register(
                owner, ans_name, _display_name(body), _endpoints(body, ans_name), csr_pem
            )
        except CsrRejectedError:
            raise
        except ValueError:
            raise BadRequestError from None
        agent_id = registration.agent_id
        return JSONResponse(
            {
                "agentId": agent_id,
                "status": registration.status.value,
                "ansName": str(registration.ans_name),
                "nextSteps": [
                    {"action": "VERIFY_ACME", "href": f"/v2/ans/agents/{agent_id}/verify-acme"}
                ],
            },
            status_code=202,
        )

    async def verify_acme(request: Request, owner: str) -> JSONResponse:
        """Run the (skipped) ACME step and issue the identity certificate."""
        registration = registry.verify_acme(owner, request.path_params["agent_id"])
        return _agent_status(registration, "DNS_PROVISIONING")

    async def verify_dns(request: Request, owner: str) -> JSONResponse:
        """Run the (skipped) DNS step and activate the agent."""
        registration = registry.verify_dns(owner, request.path_params["agent_id"])
        return _agent_status(registration, "COMPLETED")

    async def get_agent(request: Request, owner: str) -> JSONResponse:
        """Return the owner's ``AgentDetails``."""
        registration = registry.get(owner, request.path_params["agent_id"])
        return JSONResponse(_agent_details(registration))

    async def identity_certificates(request: Request, owner: str) -> JSONResponse:
        """Return every identity certificate issued for the agent."""
        registration = registry.get(owner, request.path_params["agent_id"])
        return JSONResponse(
            [_certificate(pem, root_pem) for pem in registration.identity_cert_pems]
        )

    async def revoke(request: Request, owner: str) -> JSONResponse:
        """Revoke the agent with a reason from the RA v2 enum."""
        body = await _json_body(request)
        try:
            reason = RevocationReason(body.get("reason"))
        except ValueError:
            raise BadRequestError from None
        comments = _optional_str(body, "comments")
        if comments is not None and len(comments) > MAX_COMMENTS:
            raise BadRequestError
        registration = registry.revoke(owner, request.path_params["agent_id"], reason)
        return JSONResponse(
            {
                "agentId": registration.agent_id,
                "ansName": str(registration.ans_name),
                "status": registration.status.value,
                "revokedAt": registration.revoked_at.isoformat()
                if registration.revoked_at
                else None,
                "reason": reason.value,
            }
        )

    async def badge(request: Request) -> JSONResponse:
        """Return the public TL badge; no authentication."""
        try:
            registration = registry.badge(request.path_params["agent_id"])
        except RegistryError:
            return _error(404, "NOT_FOUND")
        document = badge_document(registration)
        if document is None:
            return _error(404, "NOT_FOUND")
        return JSONResponse(document)

    agent = "/v2/ans/agents/{agent_id}"
    return Starlette(
        routes=[
            Route("/v2/ans/agents", ra(register), methods=["POST"]),
            Route(agent, ra(get_agent), methods=["GET"]),
            Route(f"{agent}/verify-acme", ra(verify_acme), methods=["POST"]),
            Route(f"{agent}/verify-dns", ra(verify_dns), methods=["POST"]),
            Route(f"{agent}/certificates/identity", ra(identity_certificates), methods=["GET"]),
            Route(f"{agent}/revoke", ra(revoke), methods=["POST"]),
            Route("/v1/agents/{agent_id}", badge, methods=["GET"]),
        ]
    )


def badge_document(registration: Registration) -> dict[str, Any] | None:
    """Build the public TL badge, or ``None`` while the registration has no TL event.

    The shape is the V2 ``TransparencyLog`` envelope of ``api-spec-tl-v2.yaml``. The
    latest event is ``AGENT_REGISTERED`` (sealed at activation) or ``AGENT_REVOKED``.
    A registration that never became active has no event, so the TL answers 404.
    The mock does not sign: ``signature`` fields and ``merkleProof`` are placeholders.
    """
    if registration.activated_at is None:
        return None
    event: dict[str, Any] = {
        "ansId": registration.agent_id,
        "ansName": str(registration.ans_name),
        "raId": MOCK_RA_ID,
        "agent": {
            "host": registration.ans_name.agent_host,
            "name": registration.display_name,
            "version": registration.ans_name.version,
        },
    }
    if registration.revoked_at is not None and registration.revocation_reason is not None:
        event["eventType"] = "AGENT_REVOKED"
        event["timestamp"] = registration.revoked_at.isoformat()
        event["revokedAt"] = registration.revoked_at.isoformat()
        event["revocationReasonCode"] = registration.revocation_reason.value
    else:
        event["eventType"] = "AGENT_REGISTERED"
        event["timestamp"] = registration.activated_at.isoformat()
        event["attestations"] = {
            "identityCerts": [_attested_cert(pem) for pem in registration.identity_cert_pems],
            "serverCerts": [],
        }
    log_id = uuid.uuid5(uuid.NAMESPACE_URL, f"{registration.agent_id}/{event['eventType']}")
    return {
        "schemaVersion": "V2",
        "status": registration.status.value,
        "signature": UNSIGNED,
        "merkleProof": {"leafIndex": 0, "treeSize": 1, "leafHash": "", "rootHash": "", "path": []},
        "payload": {
            "logId": str(log_id),
            "producer": {"event": event, "keyId": MOCK_RA_ID, "signature": UNSIGNED},
        },
    }


def _attested_cert(pem: str) -> dict[str, str]:
    """Build one ``identityCerts[]`` entry (ANS-1 section 6.1)."""
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return {
        "fingerprint": str(CertFingerprint.of(cert)),
        "type": IDENTITY_CERT_TYPE,
        "notAfter": cert.not_valid_after_utc.isoformat(),
    }


async def _json_body(request: Request) -> dict[str, Any]:
    """Read a JSON object body of at most ``MAX_BODY_BYTES``."""
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_BODY_BYTES:
            raise BadRequestError
    try:
        body = json.loads(data)
    except ValueError:
        raise BadRequestError from None
    if not isinstance(body, dict):
        raise BadRequestError
    return body


def _ans_name(body: Mapping[str, Any]) -> ANSName:
    """Build the ANSName from ``version`` and ``agentHost``."""
    version, host = body.get("version"), body.get("agentHost")
    if not isinstance(version, str) or not isinstance(host, str):
        raise BadRequestError
    match = _VERSION_RE.fullmatch(version)
    if match is None:
        raise BadRequestError
    try:
        return ANSName(*(int(part) for part in match.groups()), host)
    except InvalidANSNameError:
        raise BadRequestError from None


def _display_name(body: Mapping[str, Any]) -> str:
    """Return ``agentDisplayName``, required and at most 64 characters."""
    name = body.get("agentDisplayName")
    if not isinstance(name, str) or not 0 < len(name) <= MAX_DISPLAY_NAME:
        raise BadRequestError
    return name


def _endpoints(body: Mapping[str, Any], ans_name: ANSName) -> tuple[Endpoint, ...]:
    """Return at least one endpoint; each URL host must equal the agent host (ANS-1)."""
    raw = body.get("endpoints")
    if not isinstance(raw, list) or not raw:
        raise BadRequestError
    endpoints = []
    for item in raw:
        if not isinstance(item, dict) or not isinstance(item.get("agentUrl"), str):
            raise BadRequestError
        try:
            protocol = EndpointProtocol(item.get("protocol"))
            host = urlsplit(item["agentUrl"]).hostname
        except ValueError:
            raise BadRequestError from None
        if host != ans_name.agent_host:
            raise BadRequestError
        endpoints.append(Endpoint(protocol, item["agentUrl"]))
    return tuple(endpoints)


def _optional_str(body: Mapping[str, Any], key: str) -> str | None:
    """Return an optional string field; reject any other type."""
    value = body.get(key)
    if value is not None and not isinstance(value, str):
        raise BadRequestError
    return value


def _agent_status(registration: Registration, phase: str) -> JSONResponse:
    """Build the 202 ``AgentStatus`` reply of the verify steps."""
    return JSONResponse(
        {"agentId": registration.agent_id, "status": registration.status.value, "phase": phase},
        status_code=202,
    )


def _agent_details(registration: Registration) -> dict[str, Any]:
    """Build the ``AgentDetails`` reply."""
    return {
        "agentId": registration.agent_id,
        "ansName": str(registration.ans_name),
        "agentDisplayName": registration.display_name,
        "agentHost": registration.ans_name.agent_host,
        "version": registration.ans_name.version,
        "endpoints": [
            {"protocol": e.protocol.value, "agentUrl": e.agent_url} for e in registration.endpoints
        ],
        "agentStatus": registration.status.value,
    }


def _certificate(pem: str, root_pem: str) -> dict[str, Any]:
    """Build one ``CertificateResponse`` entry."""
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    return {
        "certificatePEM": pem,
        "chainPEM": root_pem,
        "certificateValidFrom": cert.not_valid_before_utc.isoformat(),
        "certificateValidTo": cert.not_valid_after_utc.isoformat(),
    }


def _error(status: int, code: str) -> JSONResponse:
    """Build an error reply that carries only a fixed code."""
    return JSONResponse({"code": code}, status_code=status)
