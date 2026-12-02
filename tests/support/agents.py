"""Two fixed test agents, A and B, with keys, certificates and verified identities."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from a2a_trust.identity.certificates import VerifiedIdentity, verify_identity_certificate
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.signing import KeySigner
from a2a_trust.identity.trust_store import TrustStore
from a2a_trust.ledger.records import (
    ZERO,
    ZERO_PIN,
    Ack,
    AckPolicy,
    Envelope,
    EnvelopeKind,
    sha256,
)

from .pki import NOW, issue_identity, make_key, make_root

ROOT = make_root()
TRUST = TrustStore((ROOT.cert,))


@dataclass(frozen=True)
class TestAgent:
    """One agent's name, key, signer and verified identity."""

    __test__ = False

    name: ANSName
    key: ec.EllipticCurvePrivateKey
    signer: KeySigner
    identity: VerifiedIdentity

    @property
    def fingerprint(self) -> CertFingerprint:
        """Return the fingerprint of the agent's certificate."""
        return self.identity.fingerprint


def make_agent(name: str, secret: int, serial: int | None = None) -> TestAgent:
    """Create an agent whose certificate the test root issued."""
    ans_name = ANSName.parse(name)
    key = make_key(secret)
    cert = issue_identity(
        ROOT,
        key,
        uris=(name,),
        dns_names=(ans_name.agent_host,),
        common_name=None,
        serial=serial or secret,
    )
    identity = verify_identity_certificate([cert], TRUST, NOW)
    return TestAgent(ans_name, key, KeySigner(key), identity)


A = make_agent("ans://v1.0.0.alpha.agents.example", 21)
B = make_agent("ans://v1.0.0.beta.agents.example", 22)
C = make_agent("ans://v1.0.0.gamma.agents.example", 23)


def envelope(
    sender: TestAgent = A,
    receiver: TestAgent = B,
    *,
    seq: int = 1,
    prev: bytes = ZERO,
    payload: bytes = b"payload",
    signed: bool = True,
    **changes: Any,
) -> Envelope:
    """Build a message envelope from ``sender`` to ``receiver``; ``changes`` override fields."""
    fields: dict[str, Any] = {
        "kind": EnvelopeKind.MSG,
        "sender": sender.name,
        "sender_cert": sender.fingerprint,
        "receiver": receiver.name,
        "conv": sha256(b"context-1"),
        "seq": seq,
        "prev": prev,
        "payload_hash": sha256(payload),
        "ack": Ack(),
        "abandoned": (),
        "ack_policy": AckPolicy.PIGGYBACK,
        "pin": ZERO_PIN,
    }
    env = Envelope(**{**fields, **changes})
    return env.signed(sender.signer) if signed else env
