"""Mock ANS registrations and their lifecycle, as in ANS-1 and the RA v2 API.

Lifecycle: ``PENDING_VALIDATION`` -> (verify-acme) -> ``PENDING_DNS`` ->
(verify-dns) -> ``ACTIVE`` -> (revoke) -> ``REVOKED``. ``REVOKED`` is terminal.
A pending ``PENDING_VALIDATION`` registration cannot be cancelled. The mock
skips the real ACME and DNS checks.

The registry is not thread-safe. Call it from one thread, such as one event loop.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from a2a_trust.identity.names import ANSName
from a2a_trust.identity.status import LifecycleStatus

from .ca import MockCA, check_identity_csr

IdFactory = Callable[[], str]
Clock = Callable[[], datetime]


class EndpointProtocol(Enum):
    """Endpoint protocols in the RA v2 API."""

    A2A = "A2A"
    MCP = "MCP"
    HTTP_API = "HTTP_API"


class RevocationReason(Enum):
    """Revocation reasons in the RA v2 API."""

    KEY_COMPROMISE = "KEY_COMPROMISE"
    CESSATION_OF_OPERATION = "CESSATION_OF_OPERATION"
    AFFILIATION_CHANGED = "AFFILIATION_CHANGED"
    SUPERSEDED = "SUPERSEDED"
    CERTIFICATE_HOLD = "CERTIFICATE_HOLD"
    PRIVILEGE_WITHDRAWN = "PRIVILEGE_WITHDRAWN"
    AA_COMPROMISE = "AA_COMPROMISE"


class RegistryErrorCode(Enum):
    """Why a registry operation failed. The HTTP layer maps each code to a status."""

    NOT_FOUND = "NOT_FOUND"
    FORBIDDEN = "FORBIDDEN"
    ANS_NAME_TAKEN = "ANS_NAME_TAKEN"
    AGENT_HOST_TAKEN = "AGENT_HOST_TAKEN"
    INVALID_STATE = "INVALID_STATE"
    CANNOT_CANCEL = "CANNOT_CANCEL"


class RegistryError(Exception):
    """Raised when a registry operation is not allowed."""

    def __init__(self, code: RegistryErrorCode) -> None:
        """Store the code; the message is the code only."""
        super().__init__(code.value)
        self.code = code


@dataclass(frozen=True)
class Endpoint:
    """One agent endpoint: its protocol and URL."""

    protocol: EndpointProtocol
    agent_url: str


@dataclass(frozen=True)
class Registration:
    """One agent registration at the mock RA."""

    agent_id: str
    owner: str
    ans_name: ANSName
    display_name: str
    endpoints: tuple[Endpoint, ...]
    status: LifecycleStatus
    created_at: datetime
    identity_csr_pem: str | None = None
    identity_cert_pems: tuple[str, ...] = field(default=())
    activated_at: datetime | None = None
    revoked_at: datetime | None = None
    revocation_reason: RevocationReason | None = None


class RegistryStore(Protocol):
    """Strategy that loads and saves all registrations."""

    def load(self) -> list[Registration]:
        """Return every stored registration."""
        ...

    def save(self, registrations: Iterable[Registration]) -> None:
        """Replace the stored registrations with ``registrations``."""
        ...


class MemoryStore:
    """Keep registrations in memory only."""

    def __init__(self) -> None:
        """Start empty."""
        self._registrations: list[Registration] = []

    def load(self) -> list[Registration]:
        """Return the saved registrations."""
        return list(self._registrations)

    def save(self, registrations: Iterable[Registration]) -> None:
        """Keep a copy of ``registrations``."""
        self._registrations = list(registrations)


class JsonFileStore:
    """Keep registrations in one JSON file, replaced atomically on each save."""

    def __init__(self, path: Path) -> None:
        """Use ``path`` as the store file; it need not exist yet."""
        self._path = path

    def load(self) -> list[Registration]:
        """Read the file; return no registrations if it does not exist."""
        if not self._path.exists():
            return []
        rows = json.loads(self._path.read_text(encoding="utf-8"))
        return [_from_json(row) for row in rows]

    def save(self, registrations: Iterable[Registration]) -> None:
        """Write to a temporary file, fsync it, then rename it over the store file."""
        data = json.dumps([_to_json(r) for r in registrations], indent=2).encode("utf-8")
        tmp = self._path.with_suffix(".tmp")
        with open(tmp, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, self._path)


class Registry:
    """Register agents, move them through the lifecycle, and answer badge lookups."""

    def __init__(self, ca: MockCA, store: RegistryStore, clock: Clock, new_id: IdFactory) -> None:
        """Load existing registrations from ``store``."""
        self._ca = ca
        self._store = store
        self._clock = clock
        self._new_id = new_id
        self._by_id = {r.agent_id: r for r in store.load()}

    def register(
        self,
        owner: str,
        ans_name: ANSName,
        display_name: str,
        endpoints: tuple[Endpoint, ...],
        identity_csr_pem: str | None,
    ) -> Registration:
        """Create a ``PENDING_VALIDATION`` registration.

        Raises:
            RegistryError: ``ANS_NAME_TAKEN`` or ``AGENT_HOST_TAKEN``.
            CsrRejectedError: If the identity CSR breaks an ANS-2 rule.
            ValueError: If the CSR PEM cannot be parsed.
        """
        self._check_names_free(owner, ans_name)
        if identity_csr_pem is not None:
            check_identity_csr(x509.load_pem_x509_csr(identity_csr_pem.encode("ascii")), ans_name)
        registration = Registration(
            agent_id=self._new_id(),
            owner=owner,
            ans_name=ans_name,
            display_name=display_name,
            endpoints=endpoints,
            status=LifecycleStatus.PENDING_VALIDATION,
            created_at=self._clock(),
            identity_csr_pem=identity_csr_pem,
        )
        return self._put(registration)

    def get(self, owner: str, agent_id: str) -> Registration:
        """Return the owner's registration; hide other owners' registrations as not found.

        Raises:
            RegistryError: ``NOT_FOUND``.
        """
        registration = self._by_id.get(agent_id)
        if registration is None or registration.owner != owner:
            raise RegistryError(RegistryErrorCode.NOT_FOUND)
        return registration

    def badge(self, agent_id: str) -> Registration:
        """Return any registration for the public badge view.

        Raises:
            RegistryError: ``NOT_FOUND``.
        """
        try:
            return self._by_id[agent_id]
        except KeyError:
            raise RegistryError(RegistryErrorCode.NOT_FOUND) from None

    def verify_acme(self, owner: str, agent_id: str) -> Registration:
        """Skip the ACME check, sign the identity CSR if any, and move to ``PENDING_DNS``.

        Raises:
            RegistryError: ``NOT_FOUND``, ``FORBIDDEN`` or ``INVALID_STATE``.
        """
        registration = self._owned(owner, agent_id, LifecycleStatus.PENDING_VALIDATION)
        certs = registration.identity_cert_pems
        if registration.identity_csr_pem is not None:
            csr = x509.load_pem_x509_csr(registration.identity_csr_pem.encode("ascii"))
            cert = self._ca.issue_identity(csr, registration.ans_name)
            certs = (*certs, cert.public_bytes(Encoding.PEM).decode("ascii"))
        return self._put(
            replace(registration, status=LifecycleStatus.PENDING_DNS, identity_cert_pems=certs)
        )

    def verify_dns(self, owner: str, agent_id: str) -> Registration:
        """Skip the DNS check and move to ``ACTIVE``.

        Raises:
            RegistryError: ``NOT_FOUND``, ``FORBIDDEN`` or ``INVALID_STATE``.
        """
        registration = self._owned(owner, agent_id, LifecycleStatus.PENDING_DNS)
        active = replace(registration, status=LifecycleStatus.ACTIVE, activated_at=self._clock())
        return self._put(active)

    def revoke(self, owner: str, agent_id: str, reason: RevocationReason) -> Registration:
        """Revoke an ``ACTIVE`` or ``PENDING_DNS`` registration.

        Raises:
            RegistryError: ``NOT_FOUND``, ``FORBIDDEN``, ``CANNOT_CANCEL`` for
                ``PENDING_VALIDATION``, or ``INVALID_STATE`` for a terminal state.
        """
        registration = self._owned(owner, agent_id, None)
        if registration.status is LifecycleStatus.PENDING_VALIDATION:
            raise RegistryError(RegistryErrorCode.CANNOT_CANCEL)
        if registration.status not in (LifecycleStatus.ACTIVE, LifecycleStatus.PENDING_DNS):
            raise RegistryError(RegistryErrorCode.INVALID_STATE)
        revoked = replace(
            registration,
            status=LifecycleStatus.REVOKED,
            revoked_at=self._clock(),
            revocation_reason=reason,
        )
        return self._put(revoked)

    def _check_names_free(self, owner: str, ans_name: ANSName) -> None:
        """Refuse a live duplicate ANSName, or a host that another owner holds."""
        for existing in self._by_id.values():
            if existing.status is LifecycleStatus.REVOKED:
                continue
            if existing.ans_name == ans_name:
                raise RegistryError(RegistryErrorCode.ANS_NAME_TAKEN)
            if existing.ans_name.agent_host == ans_name.agent_host and existing.owner != owner:
                raise RegistryError(RegistryErrorCode.AGENT_HOST_TAKEN)

    def _owned(self, owner: str, agent_id: str, required: LifecycleStatus | None) -> Registration:
        """Return the registration if ``owner`` holds it and it is in ``required`` state."""
        registration = self._by_id.get(agent_id)
        if registration is None:
            raise RegistryError(RegistryErrorCode.NOT_FOUND)
        if registration.owner != owner:
            raise RegistryError(RegistryErrorCode.FORBIDDEN)
        if required is not None and registration.status is not required:
            raise RegistryError(RegistryErrorCode.INVALID_STATE)
        return registration

    def _put(self, registration: Registration) -> Registration:
        """Store ``registration`` and persist all registrations."""
        self._by_id[registration.agent_id] = registration
        self._store.save(self._by_id.values())
        return registration


def _to_json(registration: Registration) -> dict[str, Any]:
    """Convert a registration to a JSON-ready dict."""
    return {
        "agentId": registration.agent_id,
        "owner": registration.owner,
        "ansName": str(registration.ans_name),
        "agentDisplayName": registration.display_name,
        "endpoints": [
            {"protocol": e.protocol.value, "agentUrl": e.agent_url} for e in registration.endpoints
        ],
        "status": registration.status.value,
        "createdAt": registration.created_at.isoformat(),
        "activatedAt": registration.activated_at.isoformat() if registration.activated_at else None,
        "identityCsrPEM": registration.identity_csr_pem,
        "identityCertificatePEMs": list(registration.identity_cert_pems),
        "revokedAt": registration.revoked_at.isoformat() if registration.revoked_at else None,
        "revocationReason": (
            registration.revocation_reason.value if registration.revocation_reason else None
        ),
    }


def _from_json(row: dict[str, Any]) -> Registration:
    """Rebuild a registration from the dict ``_to_json`` made."""
    return Registration(
        agent_id=row["agentId"],
        owner=row["owner"],
        ans_name=ANSName.parse(row["ansName"]),
        display_name=row["agentDisplayName"],
        endpoints=tuple(
            Endpoint(EndpointProtocol(e["protocol"]), e["agentUrl"]) for e in row["endpoints"]
        ),
        status=LifecycleStatus(row["status"]),
        created_at=datetime.fromisoformat(row["createdAt"]),
        activated_at=datetime.fromisoformat(row["activatedAt"]) if row["activatedAt"] else None,
        identity_csr_pem=row["identityCsrPEM"],
        identity_cert_pems=tuple(row["identityCertificatePEMs"]),
        revoked_at=datetime.fromisoformat(row["revokedAt"]) if row["revokedAt"] else None,
        revocation_reason=(
            RevocationReason(row["revocationReason"]) if row["revocationReason"] else None
        ),
    )
