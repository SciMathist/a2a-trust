"""Create the mock ANS, register both agents, and write both sidecar configs.

The mock ANS app runs in process for the registration, so ``setup`` needs no
server. Each agent gets a new P-256 identity key. Nothing is overwritten: run
``reset`` first to start again.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec
from starlette.testclient import TestClient

from a2a_trust.identity.names import ANSName
from mock_ans.ca import CERT_FILE
from mock_ans.cli import AGENT_ID_FILE, API_KEY_FILE, init, load_app, register_agent, save_agent

from .layout import PLAIN_HOST, ROGUE_HOST, Layout, SideSpec


@dataclass(frozen=True)
class Addresses:
    """How the two sidecars reach each other: each side's public URL."""

    public_urls: dict[str, str]

    @classmethod
    def local(cls, layout: Layout) -> Addresses:
        """Return plain HTTP addresses on 127.0.0.1, for one machine."""
        return cls({side.name: f"http://127.0.0.1:{side.public_port}" for side in layout.sides})


def setup(layout: Layout, addresses: Addresses | None = None) -> None:
    """Create the mock ANS and both identities, then write both sidecar configs.

    Raises:
        FileExistsError: If the PoC was set up before.
    """
    addresses = addresses or Addresses.local(layout)
    layout.ans_dir.mkdir(parents=True, exist_ok=False)
    init(layout.ans_dir)
    api_key = (layout.ans_dir / API_KEY_FILE).read_text(encoding="ascii").strip()
    with TestClient(
        load_app(layout.ans_dir), base_url=f"http://127.0.0.1:{layout.ans_port}"
    ) as http:
        for side in layout.sides:
            key = ec.generate_private_key(ec.SECP256R1())
            name = ANSName.parse(side.ans_name)
            # ANS-1: the registered endpoint must use the agent's own host.
            endpoint = f"https://{name.agent_host}/"
            agent = register_agent(http, api_key, key, name, endpoint, side.name)
            save_agent(layout.identity_dir(side), key, agent)
    for side in layout.sides:
        write_config(layout, side, addresses)


def write_config(layout: Layout, side: SideSpec, addresses: Addresses) -> None:
    """Write the sidecar config of ``side``.

    Each side knows the other as a peer. The root side also lists the plain agent and
    the rogue server, so the scenarios can show both being refused. Peers are
    checked again every 5 seconds, so a revocation shows quickly in the demo.
    """
    identity = layout.identity_dir(side)
    peer = layout.peer_of(side)
    lines = {
        "ans_name": side.ans_name,
        "agent_id": (identity / AGENT_ID_FILE).read_text(encoding="ascii").strip(),
        "agent_url": f"http://127.0.0.1:{side.agent_port}",
        "public_url": addresses.public_urls[side.name],
        "public_host": "127.0.0.1",
        "public_port": side.public_port,
        "local_port": side.local_port,
        "ledger_dir": layout.ledger_dir(side).as_posix(),
        "tl_url": f"http://127.0.0.1:{layout.ans_port}",
    }
    text = "".join(f"{key} = {_toml(value)}\n" for key, value in lines.items())
    text += "\n[identity]\n"
    text += f"key = {_toml((identity / 'identity-key.pem').as_posix())}\n"
    text += f"chain = {_toml((identity / 'identity-chain.pem').as_posix())}\n"
    text += f"trust_root = {_toml((layout.ans_dir / CERT_FILE).as_posix())}\n"
    text += "\n[peers]\n"
    text += f"{_toml(peer.host)} = {_toml(addresses.public_urls[peer.name])}\n"
    if side.name == layout.root.name:
        text += f"{_toml(PLAIN_HOST)} = {_toml(f'http://127.0.0.1:{layout.plain_agent_port}')}\n"
        text += f"{_toml(ROGUE_HOST)} = {_toml(f'http://127.0.0.1:{layout.rogue_port}')}\n"
    text += f"\n[timing]\npeer_recheck_ms = {PEER_RECHECK_MS}\n"
    path = layout.config_path(side)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


PEER_RECHECK_MS = 5_000


def _toml(value: object) -> str:
    """Return ``value`` as a TOML literal; JSON strings and integers are valid TOML."""
    return json.dumps(value)
