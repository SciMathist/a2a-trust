"""Scenarios that show the trust layer refusing what it must refuse.

Each scenario runs against a started PoC and returns an ``Outcome``: whether the
expected refusal happened, and what the sidecar said. No scenario needs an LLM.
"""

from __future__ import annotations

import copy
import ssl
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from a2a_trust.extension import TrustParams, declare
from a2a_trust.identity.certificates import load_pem_chain
from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.identity.signing import KeySigner
from a2a_trust.ledger.log import EntrySpec, Ledger
from a2a_trust.ledger.records import Entry
from a2a_trust.ledger.settings import LedgerSettings
from a2a_trust.ledger.store import FileLogStore, MemoryLogStore
from a2a_trust.sidecar.config import load_config
from mock_ans.ca import MockCA
from mock_ans.cli import (
    AGENT_CHAIN_FILE,
    AGENT_ID_FILE,
    AGENT_KEY_FILE,
    API_KEY_FILE,
    revoke_agent,
)
from mock_ans.registry import RevocationReason

from .ask import ask
from .audit import audit_side, read_log, summary
from .layout import PLAIN_HOST, ROGUE_HOST, Layout
from .setup import PEER_RECHECK_MS

CARD_PATH = "/.well-known/agent-card.json"
SAMPLE_INVOICE = "Invoice INV-2026-7 from Acme. Total: 120.50 EUR"


@dataclass(frozen=True)
class Outcome:
    """The result of one scenario."""

    name: str
    passed: bool
    detail: str


def peer_card(layout: Layout, host: str) -> httpx.Response:
    """Ask the root sidecar for a peer's card, as the root agent would."""
    url = f"http://127.0.0.1:{layout.root.local_port}/peers/{host}{CARD_PATH}"
    return httpx.get(url, timeout=30)


def _refused(name: str, response: httpx.Response, expected: str) -> Outcome:
    """Pass if the sidecar refused with a reason containing ``expected``."""
    reason = response.json().get("error", "") if response.status_code != 200 else ""
    passed = response.status_code != 200 and expected in reason
    return Outcome(name, passed, f"HTTP {response.status_code}: {reason or 'served'}")


def plain_peer(layout: Layout) -> Outcome:
    """The root sidecar refuses the plain agent: its card has no a2a-trust extension."""
    return _refused("plain-peer", peer_card(layout, PLAIN_HOST), "card is invalid")


def plain_caller(layout: Layout) -> Outcome:
    """The invoice sidecar refuses a request that a plain A2A client sends without an envelope.

    The request is the one an A2A client sends; the invoice ledger must stay unchanged.
    """
    before = _entry_count(layout, "invoice")
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": str(uuid.uuid4()),
                "role": "ROLE_USER",
                "parts": [{"text": "Invoice INV-1"}],
            }
        },
    }
    config = load_config(layout.config_path(layout.invoice))
    verify = _tls_context(config.tls_ca_file)
    headers = {"A2A-Version": "1.0"}
    response = httpx.post(
        config.public_url + "/", json=body, headers=headers, timeout=30, verify=verify
    )
    unchanged = _entry_count(layout, "invoice") == before
    outcome = _refused("plain-caller", response, "not activated")
    return Outcome(
        outcome.name, outcome.passed and unchanged, f"{outcome.detail}; ledger unchanged"
    )


def untrusted_ca(layout: Layout) -> Outcome:
    """The root sidecar refuses a peer whose certificate comes from a CA it does not trust."""
    with _rogue_server(layout):
        response = peer_card(layout, ROGUE_HOST)
    return _refused("untrusted-ca", response, "untrusted_chain")


def revoked(layout: Layout, wait: Callable[[float], None] = time.sleep) -> Outcome:
    """Revoke the invoice agent in mock ANS; the root sidecar refuses it after its re-check.

    Revocation cannot be undone: run ``reset`` and ``setup`` afterwards.
    """
    agent_id = (layout.identity_dir(layout.invoice) / AGENT_ID_FILE).read_text().strip()
    api_key = (layout.ans_dir / API_KEY_FILE).read_text(encoding="ascii").strip()
    with httpx.Client(base_url=f"http://127.0.0.1:{layout.ans_port}", timeout=30) as http:
        revoke_agent(http, api_key, agent_id, RevocationReason.KEY_COMPROMISE)
    wait(PEER_RECHECK_MS / 1000 + 1)
    return _refused("revoked", peer_card(layout, layout.invoice.host), "status_not_active")


def tampered_log(layout: Layout) -> Outcome:
    """Change one entry in a copy of the root ledger; the audit finds it.

    The live ledger is not changed: a damaged ledger stops the sidecar at its next start.
    """
    _ensure_exchange(layout)
    records = copy.deepcopy(read_log(layout, layout.root))
    baseline = audit_side(layout, layout.root, records)
    first = next(r for r in records if r["t"] == "entry")
    first["ts"] += 1
    report = audit_side(layout, layout.root, records)
    detail = f"before: {summary(baseline)}; after editing one entry: {summary(report)}"
    return Outcome("tampered-log", baseline.clean and not report.clean, detail)


def forked_log(layout: Layout) -> Outcome:
    """Rebuild and re-sign the root ledger without its first message, with the real key.

    Every signature is valid, but the pins the invoice side holds no longer match.
    """
    _ensure_exchange(layout)
    real = read_log(layout, layout.root)
    baseline = audit_side(layout, layout.root, real)
    key = load_pem_private_key(
        (layout.identity_dir(layout.root) / AGENT_KEY_FILE).read_bytes(), password=None
    )
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        return Outcome("forked-log", False, "the root identity key is not an EC key")
    store = MemoryLogStore()
    signer = KeySigner(key)
    forged = Ledger(store, signer, _own_fingerprint(layout), LedgerSettings(), _wall_clock_ms)
    entries = [
        Entry.from_json({k: v for k, v in r.items() if k != "t"}) for r in real if r["t"] == "entry"
    ]
    for e in entries[1:]:
        spec = EntrySpec(e.kind, e.peer, e.conv, e.seq, e.obj_hash, e.envelope, e.detail)
        with forged.batch() as batch:
            batch.add(spec)
    report = audit_side(layout, layout.root, store.read())
    detail = f"before: {summary(baseline)}; after a re-signed rewrite: {summary(report)}"
    return Outcome("forked-log", baseline.clean and not report.clean, detail)


SCENARIOS: dict[str, Callable[[Layout], Outcome]] = {
    "plain-peer": plain_peer,
    "plain-caller": plain_caller,
    "untrusted-ca": untrusted_ca,
    "tampered-log": tampered_log,
    "forked-log": forked_log,
    "revoked": revoked,
}
"""Every scenario by name. ``revoked`` changes mock ANS for good, so it runs last."""


def _tls_context(ca_file: Path | None) -> ssl.SSLContext:
    """Return a TLS context that trusts the system CAs and the PoC's dev CA, if any."""
    context = ssl.create_default_context()
    if ca_file is not None:
        context.load_verify_locations(cafile=str(ca_file))
    return context


def _ensure_exchange(layout: Layout, settle_s: float = 2.0) -> None:
    """Make sure the root ledger has a message; then let the receipts settle."""
    if not any(r["t"] == "entry" for r in read_log(layout, layout.root)):
        ask(f"http://127.0.0.1:{layout.root.agent_port}/", SAMPLE_INVOICE)
    time.sleep(settle_s)


def _own_fingerprint(layout: Layout) -> CertFingerprint:
    """Return the fingerprint of the root agent's certificate."""
    chain = load_pem_chain((layout.identity_dir(layout.root) / AGENT_CHAIN_FILE).read_bytes())
    return CertFingerprint.of(chain[0])


def _wall_clock_ms() -> int:
    """Return the current time in milliseconds, for the forger's ledger."""
    return time.time_ns() // 1_000_000


def _entry_count(layout: Layout, name: str) -> int:
    """Return the number of records in one side's ledger."""
    side = layout.root if name == "root" else layout.invoice
    path = layout.ledger_dir(side) / "ledger.jsonl"
    if not path.exists():
        return 0
    store = FileLogStore(path)
    try:
        return len(store.read())
    finally:
        store.close()


@contextmanager
def _rogue_server(layout: Layout) -> Iterator[None]:
    """Serve a card and a certificate chain from a CA nobody trusts, on the rogue port."""
    url = f"http://127.0.0.1:{layout.rogue_port}"
    name = ANSName.parse(f"ans://v1.0.0.{ROGUE_HOST}")
    key = ec.generate_private_key(ec.SECP256R1())
    ca = MockCA.create(ec.generate_private_key(ec.SECP256R1()), _now, x509.random_serial_number)
    cert = ca.issue_identity(build_identity_csr(key, name), name)
    chain = cert.public_bytes(Encoding.PEM) + ca.root_certificate.public_bytes(Encoding.PEM)
    params = TrustParams(name, "rogue", f"{url}/a2a-trust/cert.pem", f"{url}/a2a-trust/ledger")
    card = declare({"name": "rogue", "capabilities": {}}, params, url)

    async def serve_card(request: Request) -> Response:
        """Serve the rogue card."""
        return JSONResponse(card)

    async def serve_cert(request: Request) -> Response:
        """Serve the rogue chain."""
        return Response(chain, media_type="application/x-pem-file")

    app = Starlette(routes=[Route(CARD_PATH, serve_card), Route("/a2a-trust/cert.pem", serve_cert)])
    server = uvicorn.Server(
        uvicorn.Config(app, "127.0.0.1", layout.rogue_port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    try:
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def _now() -> datetime:
    """Return the current UTC time, for the rogue CA."""
    return datetime.now(UTC)
