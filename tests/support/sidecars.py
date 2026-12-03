"""Run two sidecars and two stub agents in one process, joined by ASGI transports."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from a2a_trust.identity.status import LifecycleStatus, StaticStatusClient
from a2a_trust.ledger.records import Entry, EntryKind
from a2a_trust.sidecar.app import Sidecar, build
from a2a_trust.sidecar.config import SidecarConfig, parse_config

from .agents import ROOT, A, B, TestAgent
from .clock import FakeClock
from .pki import NOW

ALPHA_HOST = A.name.agent_host
BETA_HOST = B.name.agent_host
PORTS = {"alpha": (8101, 9101, 9102), "beta": (8201, 9201, 9202)}
"""Agent, public and local port of each side."""


def rpc(text: str = "hello", context: str = "ctx-1", method: str = "SendMessage") -> bytes:
    """Return a JSON-RPC request body that sends ``text``."""
    message = {
        "messageId": "m-1",
        "role": "ROLE_USER",
        "contextId": context,
        "parts": [{"text": text}],
    }
    return json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"message": message}}
    ).encode()


@dataclass
class StubAgent:
    """An A2A agent that answers every request with its own name and the request text."""

    name: str
    port: int
    calls: list[bytes] = field(default_factory=list)
    versions: list[str | None] = field(default_factory=list)
    """The ``A2A-Version`` header of each call, or None."""

    def app(self) -> Starlette:
        """Return the stub's ASGI app."""

        async def card(request: Request) -> Response:
            """Serve the stub's card."""
            return JSONResponse(
                {
                    "name": self.name,
                    "capabilities": {"streaming": True},
                    "supportedInterfaces": [
                        {
                            "url": f"http://127.0.0.1:{self.port}",
                            "protocolBinding": "JSONRPC",
                            "protocolVersion": "1.0",
                        }
                    ],
                }
            )

        async def answer(request: Request) -> Response:
            """Answer a JSON-RPC request."""
            body = await request.body()
            self.calls.append(body)
            self.versions.append(request.headers.get("A2A-Version"))
            text = json.loads(body)["params"]["message"]["parts"][0]["text"]
            return JSONResponse({"jsonrpc": "2.0", "id": 1, "result": f"{self.name}: {text}"})

        return Starlette(
            routes=[
                Route("/.well-known/agent-card.json", card, methods=["GET"]),
                Route("/", answer, methods=["POST"]),
            ]
        )


class Router(httpx.AsyncBaseTransport):
    """Send each request to the ASGI app registered for its port; a down port refuses."""

    def __init__(self) -> None:
        """Start with no apps."""
        self.apps: dict[int, Any] = {}
        self.down: set[int] = set()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Route ``request`` by port."""
        port = request.url.port
        if port is None or port in self.down or port not in self.apps:
            raise httpx.ConnectError("connection refused")
        return await httpx.ASGITransport(app=self.apps[port]).handle_async_request(request)


@dataclass
class Side:
    """One agent and its sidecar."""

    agent: StubAgent
    sidecar: Sidecar
    config: SidecarConfig

    def kinds(self) -> list[EntryKind]:
        """Return the kinds of the logged entries, in order."""
        return [e.kind for e in self.entries()]

    def entries(self) -> list[Entry]:
        """Return the logged entries, in order."""
        return entries(self.records())

    def records(self) -> list[dict[str, Any]]:
        """Return the raw log records."""
        return self.sidecar.store.read()


def entries(records: list[dict[str, Any]]) -> list[Entry]:
    """Return the entries among raw log records."""
    return [
        Entry.from_json({k: v for k, v in r.items() if k != "t"})
        for r in records
        if r["t"] == "entry"
    ]


def _write_identity(agent: TestAgent, folder: Path) -> None:
    """Write the agent's key, certificate and the test root into ``folder``."""
    folder.mkdir(parents=True, exist_ok=True)
    key = agent.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    (folder / "key.pem").write_bytes(key)
    (folder / "chain.pem").write_bytes(agent.identity.certificate.public_bytes(Encoding.PEM))
    (folder / "root.pem").write_bytes(ROOT.cert.public_bytes(Encoding.PEM))


def side_config(agent: TestAgent, side: str, peer: str, folder: Path) -> SidecarConfig:
    """Return the config of ``side``, which knows only ``peer``."""
    _write_identity(agent, folder)
    agent_port, public_port, local_port = PORTS[side]
    peer_host = ALPHA_HOST if peer == "alpha" else BETA_HOST
    data = {
        "ans_name": str(agent.name),
        "agent_id": f"id-{side}",
        "agent_url": f"http://127.0.0.1:{agent_port}",
        "public_url": f"http://127.0.0.1:{public_port}",
        "public_port": public_port,
        "local_port": local_port,
        "ledger_dir": "ledger",
        "tl_url": "http://127.0.0.1:8900",
        "identity": {"key": "key.pem", "chain": "chain.pem", "trust_root": "root.pem"},
        "peers": {peer_host: f"http://127.0.0.1:{PORTS[peer][1]}"},
    }
    return parse_config(data, folder)


@dataclass
class Pair:
    """Alpha and beta, their router, their HTTP client and their shared clock."""

    alpha: Side
    beta: Side
    router: Router
    http: httpx.AsyncClient
    clock: FakeClock

    async def send(self, body: bytes, **headers: str) -> httpx.Response:
        """Post ``body`` from alpha's agent to beta through alpha's sidecar."""
        url = f"http://127.0.0.1:{PORTS['alpha'][2]}/peers/{BETA_HOST}"
        return await self.http.post(url, content=body, headers=headers)

    async def beta_goes_down(self) -> None:
        """Let alpha verify beta first, then make beta's public listener refuse connections."""
        await self.alpha.sidecar.node.peer_card(BETA_HOST)
        self.router.down.add(PORTS["beta"][1])

    async def settle(self) -> None:
        """Let both sidecars run their timers until every receipt is out."""
        for _ in range(3):
            self.clock.advance(1_000)
            for side in (self.alpha, self.beta):
                await side.sidecar.node.tick()
                await side.sidecar.node.drain()

    def close(self) -> None:
        """Close both log files."""
        self.alpha.sidecar.store.close()
        self.beta.sidecar.store.close()


def make_pair(tmp_path: Path) -> Pair:
    """Build alpha and beta with ACTIVE status for both certificates."""
    router = Router()
    http = httpx.AsyncClient(transport=router)
    clock = FakeClock(int(NOW.timestamp() * 1000))
    status = StaticStatusClient(
        {A.fingerprint: LifecycleStatus.ACTIVE, B.fingerprint: LifecycleStatus.ACTIVE}
    )
    sides = []
    for agent, name, peer in ((A, "alpha", "beta"), (B, "beta", "alpha")):
        config = side_config(agent, name, peer, tmp_path / name)
        sidecar = build(config, http, clock, status)
        stub = StubAgent(name, PORTS[name][0])
        agent_port, public_port, local_port = PORTS[name]
        router.apps.update(
            {agent_port: stub.app(), public_port: sidecar.public_app, local_port: sidecar.local_app}
        )
        sides.append(Side(stub, sidecar, config))
    return Pair(sides[0], sides[1], router, http, clock)
