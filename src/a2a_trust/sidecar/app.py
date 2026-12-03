"""Build a sidecar from its config and run its listeners and timers.

``build`` wires the parts and takes the clock, the HTTP client and, optionally,
a status client, so tests can inject them. ``serve`` runs the real process.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from starlette.applications import Starlette

from a2a_trust.ans.tl_status import TransparencyLogStatusClient
from a2a_trust.extension import TrustParams
from a2a_trust.identity.certificates import (
    CertificateRejectedError,
    load_pem_chain,
    verify_identity_certificate,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.signing import KeySigner
from a2a_trust.identity.status import StatusClient
from a2a_trust.identity.trust_store import TrustStore
from a2a_trust.ledger.log import Clock, Ledger
from a2a_trust.ledger.session import Session
from a2a_trust.ledger.store import FileLogStore

from .config import ConfigError, SidecarConfig
from .local import create_local_app
from .node import Identity, Node
from .peers import CardAgentIds, PeerDirectory
from .public import CERT_PATH, LEDGER_PATH, create_public_app
from .transport import OriginatingProxyTransport

LOG_FILE = "ledger.jsonl"


@dataclass(frozen=True)
class Sidecar:
    """A built sidecar: its node, its two ASGI apps and its log store."""

    node: Node
    public_app: Starlette
    local_app: Starlette
    store: FileLogStore


def wall_clock() -> int:
    """Return the current time in milliseconds; the only wall-clock read in the sidecar."""
    return time.time_ns() // 1_000_000


def make_http_client(config: SidecarConfig) -> httpx.AsyncClient:
    """Return the client for peers, the agent and ANS.

    Without ``outbound_proxy`` the client makes HTTPS connections itself and always
    checks the server certificate; ``tls_ca_file`` adds a private CA to the system
    CAs. With it, a TLS-originating proxy makes them (see ``transport``).
    """
    if config.outbound_proxy is not None:
        transport = OriginatingProxyTransport(httpx.AsyncHTTPTransport(), config.outbound_proxy)
        return httpx.AsyncClient(
            transport=transport, timeout=config.timing.http_timeout_ms / 1000, trust_env=False
        )
    context = ssl.create_default_context()
    if config.tls_ca_file is not None:
        context.load_verify_locations(cafile=str(config.tls_ca_file))
    return httpx.AsyncClient(verify=context, timeout=config.timing.http_timeout_ms / 1000)


def public_server_config(config: SidecarConfig, app: Starlette) -> uvicorn.Config:
    """Return the public listener's server settings, with HTTPS if ``tls_cert`` is set."""
    return uvicorn.Config(
        app,
        config.public_host,
        config.public_port,
        ssl_certfile=str(config.tls_cert) if config.tls_cert else None,
        ssl_keyfile=str(config.tls_key) if config.tls_key else None,
        log_level="warning",
    )


def local_server_config(config: SidecarConfig, app: Starlette) -> uvicorn.Config:
    """Return the local listener's server settings: plain HTTP on 127.0.0.1 only."""
    return uvicorn.Config(app, "127.0.0.1", config.local_port, log_level="warning")


def build(
    config: SidecarConfig,
    http: httpx.AsyncClient,
    clock: Clock,
    status: StatusClient | None = None,
) -> Sidecar:
    """Load the identity files, open the ledger and wire the sidecar.

    Raises:
        ConfigError: If an identity file is missing or does not match the config.
    """
    key, chain_pem, trust = _load_identity(config)
    agent_ids = CardAgentIds()
    status = status or TransparencyLogStatusClient(http, config.tl_url, agent_ids)
    directory = PeerDirectory(
        http, config.peers, trust, status, agent_ids, clock, config.timing.peer_recheck_ms
    )
    config.ledger_dir.mkdir(parents=True, exist_ok=True)
    store = FileLogStore(config.ledger_dir / LOG_FILE)
    fingerprint = _own_fingerprint(key, chain_pem, trust, config, clock)
    ledger = Ledger(store, KeySigner(key), fingerprint, config.ledger, clock)
    session = Session.restore(config.ans_name, ledger, config.ledger, clock)
    params = TrustParams(
        config.ans_name,
        config.agent_id,
        config.public_url + CERT_PATH,
        config.public_url + LEDGER_PATH,
    )
    identity = Identity(
        config.ans_name,
        params,
        chain_pem,
        config.public_url,
        f"http://127.0.0.1:{config.local_port}",
    )
    node = Node(identity, session, ledger, directory, http, config.agent_url)
    return Sidecar(node, create_public_app(node), create_local_app(node), store)


async def serve(config: SidecarConfig) -> None:
    """Run the public and local listeners and the timers until cancelled."""
    async with make_http_client(config) as http:
        sidecar = build(config, http, wall_clock)
        await sidecar.node.restart()
        public = uvicorn.Server(public_server_config(config, sidecar.public_app))
        local = uvicorn.Server(local_server_config(config, sidecar.local_app))
        try:
            await asyncio.gather(
                public.serve(),
                local.serve(),
                run_timers(sidecar.node, config.timing.tick_ms / 1000),
            )
        finally:
            sidecar.store.close()


async def run_timers(node: Node, interval: float) -> None:
    """Call ``node.tick`` every ``interval`` seconds, forever."""
    while True:
        await node.tick()
        await asyncio.sleep(interval)


def _load_identity(config: SidecarConfig) -> tuple[ec.EllipticCurvePrivateKey, bytes, TrustStore]:
    """Read the private key, the certificate chain and the trust root."""
    try:
        key = load_pem_private_key(config.identity.key.read_bytes(), password=None)
        chain_pem = config.identity.chain.read_bytes()
        trust = TrustStore.from_pem(config.identity.trust_root.read_bytes())
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot load identity files: {type(exc).__name__}") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ConfigError("identity key must be an EC key")
    return key, chain_pem, trust


def _own_fingerprint(
    key: ec.EllipticCurvePrivateKey,
    chain_pem: bytes,
    trust: TrustStore,
    config: SidecarConfig,
    clock: Clock,
) -> CertFingerprint:
    """Verify this agent's own certificate against its key and config; return its fingerprint."""
    now = datetime.fromtimestamp(clock() / 1000, UTC)
    try:
        identity = verify_identity_certificate(load_pem_chain(chain_pem), trust, now)
    except CertificateRejectedError as exc:
        raise ConfigError(f"own certificate rejected: {exc.reason.value}") from None
    if identity.ans_name != config.ans_name:
        raise ConfigError("own certificate names another agent")
    if identity.public_key.public_numbers() != key.public_key().public_numbers():
        raise ConfigError("identity key does not match the certificate")
    return identity.fingerprint
