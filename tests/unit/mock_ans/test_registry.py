"""Test mock ANS registrations and their lifecycle."""

import itertools
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from support.pki import ANS_NAME, NOW, make_csr, make_key

from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.status import LifecycleStatus
from mock_ans.ca import CsrRejectedError, MockCA
from mock_ans.registry import (
    Endpoint,
    EndpointProtocol,
    JsonFileStore,
    MemoryStore,
    Registration,
    Registry,
    RegistryError,
    RegistryErrorCode,
    RegistryStore,
    RevocationReason,
)

NAME = ANSName.parse(ANS_NAME)
ENDPOINTS = (Endpoint(EndpointProtocol.A2A, "https://invoice.agents.example/"),)
OWNER = "owner-a"
CSR_PEM = build_identity_csr(make_key(10), NAME).public_bytes(Encoding.PEM).decode("ascii")


def _registry(store: RegistryStore | None = None) -> Registry:
    """Build a registry with a fixed clock and counting ids."""
    serials, ids = itertools.count(1), itertools.count(1)
    ca = MockCA.create(make_key(1), lambda: NOW, lambda: next(serials))
    return Registry(ca, store or MemoryStore(), lambda: NOW, lambda: f"agent-{next(ids)}")


def _register(registry: Registry, name: ANSName = NAME, owner: str = OWNER) -> Registration:
    """Register ``name`` with the standard CSR when the name matches it."""
    csr = CSR_PEM if name == NAME else None
    return registry.register(owner, name, "Invoice", ENDPOINTS, csr)


def _active(registry: Registry) -> Registration:
    """Register and run both verification steps."""
    agent_id = _register(registry).agent_id
    registry.verify_acme(OWNER, agent_id)
    return registry.verify_dns(OWNER, agent_id)


def _code(error: pytest.ExceptionInfo[RegistryError]) -> RegistryErrorCode:
    """Return the code of a caught registry error."""
    return error.value.code


def test_full_lifecycle_issues_identity_certificate() -> None:
    """Register -> verify-acme -> verify-dns gives an ACTIVE agent with one cert."""
    registry = _registry()
    pending = _register(registry)

    assert pending.status is LifecycleStatus.PENDING_VALIDATION
    assert pending.identity_cert_pems == ()
    after_acme = registry.verify_acme(OWNER, pending.agent_id)
    assert after_acme.status is LifecycleStatus.PENDING_DNS
    assert len(after_acme.identity_cert_pems) == 1
    assert registry.verify_dns(OWNER, pending.agent_id).status is LifecycleStatus.ACTIVE


def test_registration_without_csr_gets_no_identity_certificate() -> None:
    """An omitted identity CSR means no identity certificate, as in ANS-1."""
    registry = _registry()
    agent_id = registry.register(OWNER, NAME, "Invoice", ENDPOINTS, None).agent_id

    assert registry.verify_acme(OWNER, agent_id).identity_cert_pems == ()


def test_rejects_bad_csr_at_registration() -> None:
    """A CSR that breaks ANS-2 is refused before anything is stored."""
    bad = make_csr(make_key(10), common_name="other.agents.example").public_bytes(Encoding.PEM)

    with pytest.raises(CsrRejectedError):
        _registry().register(OWNER, NAME, "Invoice", ENDPOINTS, bad.decode("ascii"))


def test_steps_out_of_order_are_refused() -> None:
    """verify-dns before verify-acme, and verify-acme twice, are invalid."""
    registry = _registry()
    agent_id = _register(registry).agent_id

    with pytest.raises(RegistryError) as early:
        registry.verify_dns(OWNER, agent_id)
    registry.verify_acme(OWNER, agent_id)
    with pytest.raises(RegistryError) as twice:
        registry.verify_acme(OWNER, agent_id)

    assert _code(early) is _code(twice) is RegistryErrorCode.INVALID_STATE


def test_revoke_is_terminal() -> None:
    """A revoked agent stays revoked and records when and why."""
    registry = _registry()
    agent_id = _active(registry).agent_id

    revoked = registry.revoke(OWNER, agent_id, RevocationReason.KEY_COMPROMISE)

    assert revoked.status is LifecycleStatus.REVOKED
    assert revoked.revoked_at == NOW
    assert revoked.revocation_reason is RevocationReason.KEY_COMPROMISE
    with pytest.raises(RegistryError) as again:
        registry.revoke(OWNER, agent_id, RevocationReason.SUPERSEDED)
    assert _code(again) is RegistryErrorCode.INVALID_STATE


def test_pending_validation_cannot_be_cancelled() -> None:
    """A registration still in PENDING_VALIDATION cannot be revoked (ANS-1)."""
    registry = _registry()
    agent_id = _register(registry).agent_id

    with pytest.raises(RegistryError) as caught:
        registry.revoke(OWNER, agent_id, RevocationReason.SUPERSEDED)

    assert _code(caught) is RegistryErrorCode.CANNOT_CANCEL


def test_other_owner_cannot_see_or_act() -> None:
    """GET hides other owners' agents (404); verify and revoke refuse them (403)."""
    registry = _registry()
    agent_id = _active(registry).agent_id

    with pytest.raises(RegistryError) as get:
        registry.get("owner-b", agent_id)
    with pytest.raises(RegistryError) as revoke:
        registry.revoke("owner-b", agent_id, RevocationReason.KEY_COMPROMISE)

    assert _code(get) is RegistryErrorCode.NOT_FOUND
    assert _code(revoke) is RegistryErrorCode.FORBIDDEN


def test_badge_is_public() -> None:
    """Anyone can read the badge view of any registration."""
    registry = _registry()
    agent_id = _active(registry).agent_id

    assert registry.badge(agent_id).status is LifecycleStatus.ACTIVE
    with pytest.raises(RegistryError) as missing:
        registry.badge("agent-404")
    assert _code(missing) is RegistryErrorCode.NOT_FOUND


def test_live_ans_name_cannot_be_registered_twice() -> None:
    """A second live registration of one ANSName is refused."""
    registry = _registry()
    _register(registry)

    with pytest.raises(RegistryError) as caught:
        _register(registry)

    assert _code(caught) is RegistryErrorCode.ANS_NAME_TAKEN


def test_host_of_another_owner_is_taken() -> None:
    """Another owner cannot register any version on a host already held."""
    registry = _registry()
    _register(registry)

    with pytest.raises(RegistryError) as caught:
        _register(registry, ANSName(2, 0, 0, NAME.agent_host), owner="owner-b")

    assert _code(caught) is RegistryErrorCode.AGENT_HOST_TAKEN


def test_same_owner_can_register_a_new_version() -> None:
    """The host's owner can register another version beside the first."""
    registry = _registry()
    _register(registry)

    assert _register(registry, ANSName(2, 0, 0, NAME.agent_host)).agent_id == "agent-2"


def test_revoked_name_can_be_registered_again() -> None:
    """After revocation the ANSName is free for a new registration."""
    registry = _registry()
    registry.revoke(OWNER, _active(registry).agent_id, RevocationReason.SUPERSEDED)

    assert _register(registry).status is LifecycleStatus.PENDING_VALIDATION


def test_json_store_survives_restart(tmp_path: Path) -> None:
    """A new registry on the same JSON file sees every saved field."""
    path = tmp_path / "registrations.json"
    first = _registry(JsonFileStore(path))
    revoked = first.revoke(OWNER, _active(first).agent_id, RevocationReason.KEY_COMPROMISE)

    reloaded = _registry(JsonFileStore(path)).badge(revoked.agent_id)

    assert reloaded == revoked
