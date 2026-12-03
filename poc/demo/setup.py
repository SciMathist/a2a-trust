"""Create the mock ANS, register both agents, and write both sidecar configs.

The mock ANS app runs in process for the registration, so ``setup`` needs no
server. Each agent gets a new P-256 identity key. Nothing is overwritten: run
``reset`` first to start again.

The TLS mode decides how the two sidecars reach each other:

| Mode | Peers use, on one machine | TLS done by |
| --- | --- | --- |
| ``none`` | ``http://127.0.0.1:<public port>`` | nobody |
| ``sidecar`` | ``https://localhost:<public port>`` | each sidecar, in both roles |
| ``proxy`` | ``https://localhost:<proxy port>`` | Caddy for incoming, each sidecar for outgoing |

For two machines, ``Network`` gives the real addresses. Config files use paths
relative to themselves, so the folders can be copied to the other machine.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric import ec
from starlette.testclient import TestClient

from a2a_trust.identity.names import ANSName
from mock_ans.ca import CERT_FILE
from mock_ans.cli import AGENT_ID_FILE, API_KEY_FILE, init, load_app, register_agent, save_agent

from .layout import PLAIN_HOST, ROGUE_HOST, Layout, SideSpec
from .tls import TlsFiles, make_dev_tls

TLS_MODES = ("none", "sidecar", "proxy")
PEER_RECHECK_MS = 5_000


@dataclass(frozen=True)
class Network:
    """Where the processes listen and how the two machines address each other."""

    tls: str = "none"
    listen: str = "127.0.0.1"
    """The address the public listeners and the mock ANS bind; ``0.0.0.0`` for two machines."""
    urls: dict[str, str] = field(default_factory=dict)
    """Public URL per side name, when it is not the one-machine default."""
    ans_url: str | None = None
    """How the sidecars reach the mock ANS, when not on this machine's 127.0.0.1."""
    tls_names: tuple[str, ...] = ()
    """Extra host names or IP addresses for the dev TLS certificate."""

    def __post_init__(self) -> None:
        """Check the TLS mode.

        Raises:
            ValueError: If ``tls`` is not a known mode.
        """
        if self.tls not in TLS_MODES:
            raise ValueError(f"tls must be one of {', '.join(TLS_MODES)}")


def setup(layout: Layout, network: Network | None = None) -> None:
    """Create the mock ANS and both identities, then write the configs for ``network``.

    Raises:
        FileExistsError: If the PoC was set up before.
    """
    network = network or Network()
    layout.ans_dir.mkdir(parents=True, exist_ok=False)
    init(layout.ans_dir)
    api_key = (layout.ans_dir / API_KEY_FILE).read_text(encoding="ascii").strip()
    base_url = f"http://127.0.0.1:{layout.ans_port}"
    with TestClient(load_app(layout.ans_dir), base_url=base_url) as http:
        for side in layout.sides:
            key = ec.generate_private_key(ec.SECP256R1())
            name = ANSName.parse(side.ans_name)
            # ANS-1: the registered endpoint must use the agent's own host.
            endpoint = f"https://{name.agent_host}/"
            agent = register_agent(http, api_key, key, name, endpoint, side.name)
            save_agent(layout.identity_dir(side), key, agent)
    files = None
    if network.tls != "none":
        files = make_dev_tls(layout.tls_dir, ("localhost", "127.0.0.1", *network.tls_names))
    for side in layout.sides:
        write_config(layout, side, network, files)
    if network.tls == "proxy" and files is not None:
        write_caddyfile(layout, files)
    layout.network_path.write_text(json.dumps(asdict(network)), encoding="utf-8")


def load_network(layout: Layout) -> Network:
    """Return the network settings chosen at setup."""
    data = json.loads(layout.network_path.read_text(encoding="utf-8"))
    return Network(**{**data, "tls_names": tuple(data["tls_names"])})


def public_url(layout: Layout, side: SideSpec, network: Network) -> str:
    """Return the address peers use to reach ``side``."""
    if side.name in network.urls:
        return network.urls[side.name].rstrip("/")
    if network.tls == "none":
        return f"http://127.0.0.1:{side.public_port}"
    if network.tls == "sidecar":
        return f"https://localhost:{side.public_port}"
    return f"https://localhost:{side.proxy_port}"


def write_config(layout: Layout, side: SideSpec, network: Network, files: TlsFiles | None) -> None:
    """Write the sidecar config of ``side``.

    Each side knows the other as a peer. The root side also lists the plain agent and
    the rogue server, so the scenarios can show both being refused. Peers are
    checked again every 5 seconds, so a revocation shows quickly in the demo.
    """
    path = layout.config_path(side)
    path.parent.mkdir(parents=True, exist_ok=True)
    identity = layout.identity_dir(side)
    peer = layout.peer_of(side)
    tl_url = network.ans_url or f"http://127.0.0.1:{layout.ans_port}"
    peers = {peer.host: public_url(layout, peer, network)}
    if side.name == layout.root.name:
        peers[PLAIN_HOST] = f"http://127.0.0.1:{layout.plain_agent_port}"
        peers[ROGUE_HOST] = f"http://127.0.0.1:{layout.rogue_port}"
    own_url = public_url(layout, side, network)
    lines: dict[str, object] = {
        "ans_name": side.ans_name,
        "agent_id": (identity / AGENT_ID_FILE).read_text(encoding="ascii").strip(),
        "agent_url": f"http://127.0.0.1:{side.agent_port}",
        "public_url": own_url,
        "public_host": network.listen,
        "public_port": side.public_port,
        "local_port": side.local_port,
        "ledger_dir": _relative(layout.ledger_dir(side), path),
        "tl_url": tl_url,
    }
    if any(_plain_http_off_host(url) for url in (own_url, tl_url, *peers.values())):
        lines["allow_insecure_http"] = True
    if files is not None:
        lines["tls_ca_file"] = _relative(files.ca, path)
    if files is not None and network.tls == "sidecar":
        lines["tls_cert"] = _relative(files.cert, path)
        lines["tls_key"] = _relative(files.key, path)
    text = "".join(f"{key} = {_toml(value)}\n" for key, value in lines.items())
    text += "\n[identity]\n"
    text += f"key = {_toml(_relative(identity / 'identity-key.pem', path))}\n"
    text += f"chain = {_toml(_relative(identity / 'identity-chain.pem', path))}\n"
    text += f"trust_root = {_toml(_relative(layout.ans_dir / CERT_FILE, path))}\n"
    text += "\n[peers]\n"
    text += "".join(f"{_toml(host)} = {_toml(url)}\n" for host, url in peers.items())
    text += f"\n[timing]\npeer_recheck_ms = {PEER_RECHECK_MS}\n"
    path.write_text(text, encoding="utf-8")


def write_caddyfile(layout: Layout, files: TlsFiles) -> None:
    """Write a Caddyfile: one HTTPS site per side, passing plain HTTP to its sidecar."""
    sites = [
        f":{side.proxy_port} {{\n"
        f"\ttls {files.cert.as_posix()} {files.key.as_posix()}\n"
        f"\treverse_proxy 127.0.0.1:{side.public_port}\n"
        "}\n"
        for side in layout.sides
    ]
    header = "{\n\tauto_https disable_redirects\n\tadmin off\n}\n\n"
    layout.caddyfile_path.write_text(header + "\n".join(sites), encoding="utf-8")


def _plain_http_off_host(url: str) -> bool:
    """Return whether ``url`` is plain HTTP to another machine."""
    parts = urlsplit(url)
    if parts.scheme != "http":
        return False
    host = parts.hostname or ""
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host != "localhost"


def _relative(target: Path, config: Path) -> str:
    """Return ``target`` relative to the folder of ``config``, with forward slashes."""
    return Path(os.path.relpath(target, config.parent)).as_posix()


def _toml(value: object) -> str:
    """Return ``value`` as a TOML literal; JSON strings, integers and booleans are valid TOML."""
    return json.dumps(value)
