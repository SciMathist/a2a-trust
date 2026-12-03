"""Command line for the mock ANS: ``init``, ``serve``, ``register`` and ``revoke``.

This is the edge of the mock, so it reads the wall clock and generates keys,
serials, agent ids and API keys here. Everything below it takes them injected.
"""

from __future__ import annotations

import argparse
import secrets
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from starlette.applications import Starlette

from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.names import ANSName, InvalidANSNameError

from .app import create_app
from .ca import CERT_FILE, MockCA
from .files import write_new
from .registry import JsonFileStore, Registry, RevocationReason

DEFAULT_DIR = Path(".pki/mock-ans")
DEFAULT_PORT = 8900
LISTEN_HOST = "127.0.0.1"
API_KEY_FILE = "api-key"
REGISTRATIONS_FILE = "registrations.json"
OWNER = "dev"
AGENT_KEY_FILE = "identity-key.pem"
AGENT_CHAIN_FILE = "identity-chain.pem"
AGENT_ID_FILE = "agent-id"


class CommandError(Exception):
    """Raised when a command fails; the message is safe to print."""


@dataclass(frozen=True)
class RegisteredAgent:
    """The result of a completed registration."""

    agent_id: str
    ans_name: ANSName
    chain_pem: bytes


def _now() -> datetime:
    """Return the current UTC time."""
    return datetime.now(UTC)


def init(directory: Path) -> None:
    """Create the root CA and a random API key in ``directory``.

    Raises:
        FileExistsError: If the directory already holds a CA or an API key.
    """
    ca = MockCA.create(ec.generate_private_key(ec.SECP256R1()), _now, x509.random_serial_number)
    ca.save(directory)
    write_new(directory / API_KEY_FILE, secrets.token_urlsafe(32).encode("ascii"), mode=0o600)


def load_app(directory: Path) -> Starlette:
    """Build the app from the CA, API key and registrations in ``directory``."""
    ca = MockCA.load(directory, _now, x509.random_serial_number)
    registry = Registry(
        ca, JsonFileStore(directory / REGISTRATIONS_FILE), _now, lambda: str(uuid.uuid4())
    )
    api_key = (directory / API_KEY_FILE).read_text(encoding="ascii").strip()
    return create_app(registry, ca.root_certificate, {api_key: OWNER})


def register_agent(
    http: httpx.Client,
    api_key: str,
    key: ec.EllipticCurvePrivateKey,
    ans_name: ANSName,
    endpoint_url: str,
    display_name: str,
) -> RegisteredAgent:
    """Register an agent and run both verification steps; return its id and chain.

    Raises:
        CommandError: If the RA refuses a step.
    """
    auth = {"Authorization": f"Bearer {api_key}"}
    body = {
        "agentDisplayName": display_name,
        "agentHost": ans_name.agent_host,
        "version": ans_name.version,
        "endpoints": [{"protocol": "A2A", "agentUrl": endpoint_url}],
        "identityCsrPEM": build_identity_csr(key, ans_name).public_bytes(Encoding.PEM).decode(),
    }
    agent_id = _call(http, "POST", "/v2/ans/agents", auth, body)["agentId"]
    _call(http, "POST", f"/v2/ans/agents/{agent_id}/verify-acme", auth)
    _call(http, "POST", f"/v2/ans/agents/{agent_id}/verify-dns", auth)
    certs = _call(http, "GET", f"/v2/ans/agents/{agent_id}/certificates/identity", auth)
    chain = (certs[-1]["certificatePEM"] + certs[-1]["chainPEM"]).encode("ascii")
    return RegisteredAgent(agent_id, ans_name, chain)


def revoke_agent(http: httpx.Client, api_key: str, agent_id: str, reason: RevocationReason) -> None:
    """Revoke an agent.

    Raises:
        CommandError: If the RA refuses.
    """
    auth = {"Authorization": f"Bearer {api_key}"}
    _call(http, "POST", f"/v2/ans/agents/{agent_id}/revoke", auth, {"reason": reason.value})


def save_agent(directory: Path, key: ec.EllipticCurvePrivateKey, agent: RegisteredAgent) -> None:
    """Write the agent's key (mode 0600), certificate chain and agent id; never overwrite."""
    directory.mkdir(parents=True, exist_ok=True)
    key_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    write_new(directory / AGENT_KEY_FILE, key_pem, mode=0o600)
    write_new(directory / AGENT_CHAIN_FILE, agent.chain_pem, mode=0o644)
    write_new(directory / AGENT_ID_FILE, agent.agent_id.encode("ascii"), mode=0o644)


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command; return the process exit code."""
    args = _parser().parse_args(argv)
    try:
        args.run(args)
    except (CommandError, FileExistsError, FileNotFoundError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


def _run_init(args: argparse.Namespace) -> None:
    """Handle ``init``."""
    init(args.dir)
    print(f"root certificate: {args.dir / CERT_FILE}")
    print(f"api key file:     {args.dir / API_KEY_FILE}")


def _run_serve(args: argparse.Namespace) -> None:
    """Handle ``serve``; listen on localhost unless ``--host`` says otherwise."""
    uvicorn.run(load_app(args.dir), host=args.host, port=args.port, log_level="info")


def _run_register(args: argparse.Namespace) -> None:
    """Handle ``register``."""
    try:
        ans_name = ANSName.parse(args.ans_name)
    except InvalidANSNameError:
        raise CommandError("not a valid ANSName") from None
    key = ec.generate_private_key(ec.SECP256R1())
    endpoint = args.endpoint or f"https://{ans_name.agent_host}/"
    with httpx.Client(base_url=args.url) as http:
        agent = register_agent(http, _api_key(args), key, ans_name, endpoint, args.display_name)
    save_agent(args.out, key, agent)
    print(f"agent id: {agent.agent_id}")
    print(f"identity: {args.out / AGENT_CHAIN_FILE}")


def _run_revoke(args: argparse.Namespace) -> None:
    """Handle ``revoke``."""
    with httpx.Client(base_url=args.url) as http:
        revoke_agent(http, _api_key(args), args.agent_id, RevocationReason(args.reason))
    print(f"revoked: {args.agent_id}")


def _api_key(args: argparse.Namespace) -> str:
    """Read the API key from ``--dir``."""
    return (args.dir / API_KEY_FILE).read_text(encoding="ascii").strip()


def _call(
    http: httpx.Client,
    method: str,
    path: str,
    headers: dict[str, str],
    body: dict[str, object] | None = None,
) -> Any:
    """Send one RA request and return its JSON body.

    Raises:
        CommandError: For a network error or any non-2xx reply.
    """
    try:
        response = http.request(method, path, headers=headers, json=body)
    except httpx.HTTPError:
        raise CommandError("mock ANS unreachable") from None
    if not response.is_success:
        raise CommandError(f"{method} {path} failed with HTTP {response.status_code}")
    return response.json()


def _parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(prog="mock-ans", description="Dev-only mock ANS CA and RA.")
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="CA and API key folder")
    commands = parser.add_subparsers(required=True)

    init_cmd = commands.add_parser("init", help="create the root CA and an API key")
    init_cmd.set_defaults(run=_run_init)

    serve = commands.add_parser("serve", help="serve the RA and TL")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    serve.add_argument(
        "--host",
        default=LISTEN_HOST,
        help=f"address to listen on (default {LISTEN_HOST}); dev only, never expose it",
    )
    serve.set_defaults(run=_run_serve)

    url = f"http://{LISTEN_HOST}:{DEFAULT_PORT}"
    register = commands.add_parser("register", help="register an agent and save its identity")
    register.add_argument("--ans-name", required=True, help="e.g. ans://v1.0.0.x.agents.example")
    register.add_argument("--out", type=Path, required=True, help="folder for key and cert")
    register.add_argument("--endpoint", help="A2A endpoint URL (default https://<host>/)")
    register.add_argument("--display-name", default="A2A agent")
    register.add_argument("--url", default=url, help="mock ANS base URL")
    register.set_defaults(run=_run_register)

    revoke = commands.add_parser("revoke", help="revoke an agent")
    revoke.add_argument("--agent-id", required=True)
    revoke.add_argument("--reason", choices=[r.value for r in RevocationReason], required=True)
    revoke.add_argument("--url", default=url, help="mock ANS base URL")
    revoke.set_defaults(run=_run_revoke)
    return parser
