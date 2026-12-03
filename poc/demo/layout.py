"""Where the PoC keeps its generated state, and which ports each process uses.

All generated state lives in folders that git ignores: ``.pki/poc``,
``.sidecar/poc`` and ``.ledger/poc`` under the base folder (the repository root
by default). ``port_offset`` moves every port, so tests never collide with a
running demo.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ANS_PORT = 8900
PLAIN_AGENT_PORT = 8002
ROGUE_PORT = 8003
PLAIN_HOST = "plain.agents.example"
ROGUE_HOST = "rogue.agents.example"


@dataclass(frozen=True)
class SideSpec:
    """One agent with its sidecar: its name and its ports."""

    name: str
    """Short name, also the folder name: ``root`` or ``invoice``."""
    ans_name: str
    agent_port: int
    public_port: int
    local_port: int
    proxy_port: int
    """The HTTPS port of the reverse proxy in front of the public listener."""

    @property
    def host(self) -> str:
        """Return the agent host part of the ANSName."""
        return self.ans_name.split(".", 3)[3]

    def shifted(self, offset: int) -> SideSpec:
        """Return the same side with every port moved by ``offset``."""
        return replace(
            self,
            agent_port=self.agent_port + offset,
            public_port=self.public_port + offset,
            local_port=self.local_port + offset,
            proxy_port=self.proxy_port + offset,
        )


ROOT = SideSpec("root", "ans://v1.0.0.root.agents.example", 8000, 9101, 9102, 9443)
INVOICE = SideSpec("invoice", "ans://v1.0.0.invoice.agents.example", 8001, 9201, 9202, 9444)


@dataclass(frozen=True)
class Layout:
    """The PoC's folders and ports."""

    base: Path = REPO_ROOT
    port_offset: int = 0

    @property
    def root(self) -> SideSpec:
        """Return the root agent's side."""
        return ROOT.shifted(self.port_offset)

    @property
    def invoice(self) -> SideSpec:
        """Return the invoice specialist's side."""
        return INVOICE.shifted(self.port_offset)

    @property
    def sides(self) -> tuple[SideSpec, SideSpec]:
        """Return both sides, root first."""
        return self.root, self.invoice

    def peer_of(self, side: SideSpec) -> SideSpec:
        """Return the other side."""
        return self.invoice if side.name == ROOT.name else self.root

    @property
    def ans_port(self) -> int:
        """Return the mock ANS port."""
        return ANS_PORT + self.port_offset

    @property
    def plain_agent_port(self) -> int:
        """Return the port of the agent that runs without a sidecar."""
        return PLAIN_AGENT_PORT + self.port_offset

    @property
    def rogue_port(self) -> int:
        """Return the port of the rogue server whose certificate no one trusts."""
        return ROGUE_PORT + self.port_offset

    @property
    def ans_dir(self) -> Path:
        """Return the mock ANS folder: root CA, API key, registrations."""
        return self.base / ".pki" / "poc" / "mock-ans"

    def identity_dir(self, side: SideSpec) -> Path:
        """Return the folder with the side's identity key, chain and agent id."""
        return self.base / ".pki" / "poc" / side.name

    @property
    def tls_dir(self) -> Path:
        """Return the folder with the dev TLS CA and the localhost certificate."""
        return self.base / ".pki" / "poc" / "tls"

    def config_path(self, side: SideSpec) -> Path:
        """Return the side's sidecar config file."""
        return self.base / ".sidecar" / "poc" / f"{side.name}.toml"

    def ledger_dir(self, side: SideSpec) -> Path:
        """Return the side's ledger folder."""
        return self.base / ".ledger" / "poc" / side.name

    @property
    def network_path(self) -> Path:
        """Return the file that records the network settings chosen at setup."""
        return self.base / ".sidecar" / "poc" / "network.json"

    @property
    def caddyfile_path(self) -> Path:
        """Return the Caddyfile written for the ``proxy`` TLS mode."""
        return self.base / ".sidecar" / "poc" / "Caddyfile"

    @property
    def run_dir(self) -> Path:
        """Return the folder with process ids and logs of a running PoC."""
        return self.base / ".sidecar" / "poc" / "run"
