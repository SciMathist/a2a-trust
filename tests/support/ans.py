"""Build an in-process mock ANS with a fixed clock, fixed keys and counting ids."""

from __future__ import annotations

import itertools
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from starlette.applications import Starlette

from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.names import ANSName
from mock_ans.app import create_app
from mock_ans.ca import MockCA
from mock_ans.registry import MemoryStore, Registry

from .pki import ANS_NAME, NOW, make_key

API_KEY = "test-key-a"
OTHER_API_KEY = "test-key-b"


@dataclass(frozen=True)
class MockAns:
    """A mock ANS app with its CA and registry."""

    app: Starlette
    ca: MockCA
    registry: Registry


def make_mock_ans() -> MockAns:
    """Create the app with two owners: ``API_KEY`` and ``OTHER_API_KEY``."""
    serials, ids = itertools.count(100), itertools.count(1)
    ca = MockCA.create(make_key(1), lambda: NOW, lambda: next(serials))
    registry = Registry(ca, MemoryStore(), lambda: NOW, lambda: f"agent-{next(ids)}")
    app = create_app(registry, ca.root_certificate, {API_KEY: "owner-a", OTHER_API_KEY: "owner-b"})
    return MockAns(app, ca, registry)


def registration_body(
    key: ec.EllipticCurvePrivateKey | None = None, ans_name: str = ANS_NAME
) -> dict[str, object]:
    """Return a valid RA v2 registration body with an identity CSR."""
    name = ANSName.parse(ans_name)
    csr = build_identity_csr(key or make_key(10), name).public_bytes(Encoding.PEM)
    return {
        "agentDisplayName": "Invoice Specialist",
        "agentHost": name.agent_host,
        "version": name.version,
        "endpoints": [{"protocol": "A2A", "agentUrl": f"https://{name.agent_host}/"}],
        "identityCsrPEM": csr.decode("ascii"),
    }
