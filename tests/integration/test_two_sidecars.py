"""Run two sidecars, two stub agents and the mock ANS on real sockets, in each HTTPS mode.

Each sidecar checks its peer against the mock ANS transparency log. The modes are
plain HTTP; TLS in the sidecar; a proxy that ends incoming TLS; and one proxy per
side that ends incoming TLS and originates outgoing TLS. Each sidecar both opens
and accepts connections, so every mode carries traffic both ways.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from support.agents import A, B, TestAgent
from support.ans import make_mock_ans
from support.clock import FakeClock
from support.pki import NOW
from support.servers import (
    OriginatingProxy,
    TlsFiles,
    free_port,
    make_tls,
    reverse_proxy,
    running,
    serving,
)
from support.sidecars import BETA_HOST, StubAgent, entries, rpc

from a2a_trust.identity.certificates import (
    VerifiedIdentity,
    load_pem_chain,
    verify_identity_certificate,
)
from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.trust_store import TrustStore
from a2a_trust.ledger.auditor import audit
from a2a_trust.ledger.records import EntryKind
from a2a_trust.sidecar.app import (
    Sidecar,
    build,
    local_server_config,
    make_http_client,
    public_server_config,
)
from a2a_trust.sidecar.config import SidecarConfig, parse_config
from mock_ans.registry import Endpoint, EndpointProtocol, Registry, RevocationReason

pytestmark = pytest.mark.anyio
OWNER = "owner-a"
"""The owner that ``make_mock_ans`` gives to its first API key."""


@dataclass
class Node:
    """One side: its stub agent, sidecar, config and ANS agent id."""

    agent: StubAgent
    sidecar: Sidecar
    config: SidecarConfig
    agent_id: str
    identity: VerifiedIdentity
    proxy: OriginatingProxy | None
    """The side's outgoing proxy, if any; it records each target it reached."""


@dataclass
class World:
    """Both sides, the registry, the clock and a plain client for the agents."""

    alpha: Node
    beta: Node
    registry: Registry
    clock: FakeClock
    http: httpx.AsyncClient
    mode: str

    async def send(self, text: str) -> httpx.Response:
        """Post a request from alpha's agent to beta through alpha's local listener."""
        url = f"http://127.0.0.1:{self.alpha.config.local_port}/peers/{BETA_HOST}"
        return await self.http.post(url, content=rpc(text))


def _register(registry: Registry, agent: TestAgent) -> tuple[str, bytes]:
    """Register ``agent`` with the mock ANS until ACTIVE; return its id and certificate."""
    csr = build_identity_csr(agent.key, agent.name).public_bytes(Encoding.PEM).decode()
    endpoint = (Endpoint(EndpointProtocol.A2A, f"https://{agent.name.agent_host}/"),)
    agent_id = registry.register(OWNER, agent.name, "test", endpoint, csr).agent_id
    registry.verify_acme(OWNER, agent_id)
    active = registry.verify_dns(OWNER, agent_id)
    return agent_id, active.identity_cert_pems[-1].encode()


MODES = ("http", "tls-in-sidecar", "proxy-inbound", "proxy-both-ways")
"""How each side handles HTTPS: not at all; in the sidecar; a proxy for incoming
connections only; or one proxy that ends incoming TLS and originates outgoing TLS."""


@dataclass(frozen=True)
class Ports:
    """The ports of one side."""

    agent: int
    public: int
    local: int
    proxy_in: int
    proxy_out: int


def _public_url(mode: str, ports: Ports) -> str:
    """Return the address peers use for a side in ``mode``."""
    if mode == "http":
        return f"http://127.0.0.1:{ports.public}"
    if mode == "tls-in-sidecar":
        return f"https://localhost:{ports.public}"
    return f"https://localhost:{ports.proxy_in}"


def _tls_settings(mode: str, tls: TlsFiles | None, proxy_out: int) -> dict[str, str]:
    """Return the config settings that ``mode`` needs."""
    if tls is None:
        return {}
    if mode == "tls-in-sidecar":
        return {"tls_ca_file": str(tls.ca), "tls_cert": str(tls.cert), "tls_key": str(tls.key)}
    if mode == "proxy-inbound":
        return {"tls_ca_file": str(tls.ca)}
    return {"outbound_proxy": f"http://127.0.0.1:{proxy_out}"}


async def _world(tmp_path: Path, mode: str) -> AsyncIterator[World]:
    """Start everything for ``mode``; yield the world; stop everything."""
    tls = make_tls(tmp_path / "tls") if mode != "http" else None
    ans = make_mock_ans()
    clock = FakeClock(int(NOW.timestamp() * 1000))
    tl_port = free_port()
    ports = {name: Ports(*(free_port() for _ in range(5))) for name in ("a", "b")}
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(running(ans.app, tl_port))
        nodes = {}
        for name, agent, peer in (("a", A, "b"), ("b", B, "a")):
            agent_id, cert = _register(ans.registry, agent)
            folder = tmp_path / name
            folder.mkdir()
            key = agent.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            (folder / "key.pem").write_bytes(key)
            (folder / "chain.pem").write_bytes(cert)
            (folder / "root.pem").write_bytes(ans.ca.root_certificate.public_bytes(Encoding.PEM))
            p = ports[name]
            peer_agent = B if peer == "b" else A
            data = {
                "ans_name": str(agent.name),
                "agent_id": agent_id,
                "agent_url": f"http://127.0.0.1:{p.agent}",
                "public_url": _public_url(mode, p),
                "public_port": p.public,
                "local_port": p.local,
                "ledger_dir": "ledger",
                "tl_url": f"http://127.0.0.1:{tl_port}",
                "identity": {"key": "key.pem", "chain": "chain.pem", "trust_root": "root.pem"},
                "peers": {peer_agent.name.agent_host: _public_url(mode, ports[peer])},
                **_tls_settings(mode, tls, p.proxy_out),
            }
            config = parse_config(data, folder)
            http = await stack.enter_async_context(make_http_client(config))
            sidecar = build(config, http, clock)
            stack.callback(sidecar.store.close)
            stub = StubAgent(name, p.agent)
            await stack.enter_async_context(running(stub.app(), p.agent))
            await stack.enter_async_context(
                serving(public_server_config(config, sidecar.public_app))
            )
            await stack.enter_async_context(serving(local_server_config(config, sidecar.local_app)))
            proxy = OriginatingProxy(tls.ca, []) if tls else None
            if tls and mode.startswith("proxy"):
                inbound = reverse_proxy(f"http://127.0.0.1:{p.public}")
                await stack.enter_async_context(running(inbound, p.proxy_in, tls))
            if proxy and mode == "proxy-both-ways":
                await stack.enter_async_context(running(proxy.app(), p.proxy_out))
            identity = verify_identity_certificate(
                load_pem_chain(cert), TrustStore((ans.ca.root_certificate,)), NOW
            )
            nodes[name] = Node(stub, sidecar, config, agent_id, identity, proxy)
        plain = await stack.enter_async_context(httpx.AsyncClient())
        yield World(nodes["a"], nodes["b"], ans.registry, clock, plain, mode)


@pytest.fixture(params=MODES)
async def world(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[World]:
    """Yield a running world in each HTTPS mode."""
    async for built in _world(tmp_path, request.param):
        yield built


async def _settle(world: World) -> None:
    """Run both sidecars' timers until every receipt is out."""
    for _ in range(3):
        world.clock.advance(1_000)
        for node in (world.alpha, world.beta):
            await node.sidecar.node.tick()
            await node.sidecar.node.drain()


async def test_exchange_is_delivered_logged_and_audits_clean(world: World) -> None:
    """A request and its reply pass both sidecars, and both logs audit clean."""
    response = await world.send("hello")
    await _settle(world)

    assert response.status_code == 200
    assert response.json()["result"] == "b: hello"
    a_records = world.alpha.sidecar.store.read()
    b_records = world.beta.sidecar.store.read()
    ids = {n.identity.fingerprint: n.identity for n in (world.alpha, world.beta)}
    held_by_b = [e.envelope for e in entries(b_records) if e.kind is EntryKind.RECV]
    held_by_a = [e.envelope for e in entries(a_records) if e.kind is EntryKind.RECV]
    assert audit(A.name, a_records, held_by_b, ids).clean
    assert audit(B.name, b_records, held_by_a, ids).clean
    if world.mode == "proxy-both-ways":
        assert world.alpha.proxy is not None and world.beta.proxy is not None
        assert world.alpha.proxy.targets and world.beta.proxy.targets


async def test_revoked_peer_is_refused_after_the_recheck(world: World) -> None:
    """Once beta is revoked in ANS, alpha refuses it at the next status check."""
    assert (await world.send("before")).status_code == 200
    world.registry.revoke(OWNER, world.beta.agent_id, RevocationReason.KEY_COMPROMISE)
    world.clock.advance(60_000)

    response = await world.send("after")

    assert "peer failed verification" in response.json()["error"]["message"]
    assert len(world.beta.agent.calls) == 1
