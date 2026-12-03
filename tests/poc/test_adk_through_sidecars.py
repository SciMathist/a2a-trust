"""Run the real ADK root agent and invoice specialist through two sidecars, with no LLM.

The root agent runs in process with ADK's runner. Its remote sub-agent reaches the
specialist only through the root's sidecar and the specialist's sidecar, both on
real local sockets, with the mock ANS as the transparency log.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from google.adk.a2a.utils.agent_to_a2a import to_a2a
from google.adk.runners import InMemoryRunner
from google.genai import types
from support.agents import A, B, TestAgent
from support.ans import make_mock_ans
from support.clock import FakeClock
from support.pki import NOW
from support.servers import free_port, running, serving
from support.sidecars import entries

from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.ledger.records import EntryKind
from a2a_trust.sidecar.app import (
    Sidecar,
    build,
    local_server_config,
    make_http_client,
    public_server_config,
)
from a2a_trust.sidecar.config import parse_config
from agent.agent import build_agent
from agent.model_provider import ScriptedModelProvider, delegate_to
from invoice_specialist.agent import root_agent as specialist
from mock_ans.registry import Endpoint, EndpointProtocol, Registry

pytestmark = pytest.mark.anyio
OWNER = "owner-a"
INVOICE = "Invoice INV-2026-7 from Acme. Total: 120.50 EUR"


@dataclass
class Poc:
    """The running PoC: the root agent's runner and both sidecars."""

    runner: InMemoryRunner
    root_sidecar: Sidecar
    invoice_sidecar: Sidecar


def _register(registry: Registry, agent: TestAgent) -> tuple[str, bytes]:
    """Register ``agent`` with the mock ANS until ACTIVE; return its id and certificate."""
    csr = build_identity_csr(agent.key, agent.name).public_bytes(Encoding.PEM).decode()
    endpoint = (Endpoint(EndpointProtocol.A2A, f"https://{agent.name.agent_host}/"),)
    agent_id = registry.register(OWNER, agent.name, "poc", endpoint, csr).agent_id
    registry.verify_acme(OWNER, agent_id)
    return agent_id, registry.verify_dns(OWNER, agent_id).identity_cert_pems[-1].encode()


@pytest.fixture
async def poc(tmp_path: Path) -> AsyncIterator[Poc]:
    """Start mock ANS, the specialist's A2A server and both sidecars; yield the PoC."""
    ans = make_mock_ans()
    clock = FakeClock(int(NOW.timestamp() * 1000))
    tl_port, agent_port = free_port(), free_port()
    ports = {name: (free_port(), free_port()) for name in ("root", "invoice")}
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(running(ans.app, tl_port))
        sidecars = {}
        for name, agent, peer, peer_agent in (
            ("root", A, "invoice", B),
            ("invoice", B, "root", A),
        ):
            agent_id, cert = _register(ans.registry, agent)
            folder = tmp_path / name
            folder.mkdir()
            key = agent.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            (folder / "key.pem").write_bytes(key)
            (folder / "chain.pem").write_bytes(cert)
            (folder / "root.pem").write_bytes(ans.ca.root_certificate.public_bytes(Encoding.PEM))
            public, local = ports[name]
            config = parse_config(
                {
                    "ans_name": str(agent.name),
                    "agent_id": agent_id,
                    "agent_url": f"http://127.0.0.1:{agent_port}",
                    "public_url": f"http://127.0.0.1:{public}",
                    "public_port": public,
                    "local_port": local,
                    "ledger_dir": "ledger",
                    "tl_url": f"http://127.0.0.1:{tl_port}",
                    "identity": {"key": "key.pem", "chain": "chain.pem", "trust_root": "root.pem"},
                    "peers": {peer_agent.name.agent_host: f"http://127.0.0.1:{ports[peer][0]}"},
                },
                folder,
            )
            http = await stack.enter_async_context(make_http_client(config))
            sidecar = build(config, http, clock)
            stack.callback(sidecar.store.close)
            await stack.enter_async_context(
                serving(public_server_config(config, sidecar.public_app))
            )
            await stack.enter_async_context(serving(local_server_config(config, sidecar.local_app)))
            sidecars[name] = sidecar
        specialist_app = to_a2a(specialist, host="127.0.0.1", port=agent_port)
        await stack.enter_async_context(running(specialist_app, agent_port))
        card_url = (
            f"http://127.0.0.1:{ports['root'][1]}/peers/{B.name.agent_host}"
            "/.well-known/agent-card.json"
        )
        root = build_agent(ScriptedModelProvider(delegate_to("invoice_specialist")), card_url)
        yield Poc(InMemoryRunner(agent=root), sidecars["root"], sidecars["invoice"])


async def _ask(poc: Poc, text: str) -> str:
    """Send ``text`` to the root agent and return the text of its final reply."""
    session = await poc.runner.session_service.create_session(
        app_name=poc.runner.app_name, user_id="user"
    )
    message = types.Content(role="user", parts=[types.Part(text=text)])
    final = ""
    async for event in poc.runner.run_async(
        user_id="user", session_id=session.id, new_message=message
    ):
        if event.content and event.content.parts:
            final = "".join(p.text or "" for p in event.content.parts) or final
    return final


async def test_root_agent_gets_the_extraction_through_both_sidecars(poc: Poc) -> None:
    """The specialist's answer reaches the root agent, and both sidecars logged the exchange."""
    answer = await _ask(poc, INVOICE)

    fields = json.loads(answer)
    assert fields["invoice_number"] == "INV-2026-7"
    root_kinds = [e.kind for e in entries(poc.root_sidecar.store.read())]
    invoice_kinds = [e.kind for e in entries(poc.invoice_sidecar.store.read())]
    assert root_kinds[:2] == [EntryKind.SEND, EntryKind.RECV]
    assert invoice_kinds[:2] == [EntryKind.RECV, EntryKind.SEND]
