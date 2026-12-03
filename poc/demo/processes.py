"""Start and stop the PoC processes: mock ANS, both agents and both sidecars.

Each process runs with the current Python interpreter, writes its output to a
log file in the run folder, and is recorded by process id so ``stop`` can end
it. ``start`` returns once every port accepts connections.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .layout import Layout
from .setup import load_network

POC_DIR = Path(__file__).resolve().parents[1]
PIDS_FILE = "pids.json"
CARD_PATH = "/.well-known/agent-card.json"


class ProcessError(Exception):
    """A process did not start, or the PoC is already running."""


@dataclass(frozen=True)
class Process:
    """One process to run: its name, arguments, extra environment and the port it serves."""

    name: str
    args: Sequence[str]
    port: int
    env: Mapping[str, str] = field(default_factory=dict)


SIDES = ("both", "root", "invoice")
"""Which machine's processes to start: ``root`` also runs the mock ANS and the plain agent."""


def plan(layout: Layout, model: str, side: str = "both") -> list[Process]:
    """Return the processes of the PoC for ``side``, in start order.

    Raises:
        ProcessError: In the ``proxy`` TLS mode, if Caddy is not installed.
    """
    python = sys.executable
    network = load_network(layout)
    root, invoice = layout.root, layout.invoice
    card_url = f"http://127.0.0.1:{root.local_port}/peers/{invoice.host}{CARD_PATH}"
    model_env = {"POC_MODEL": model}
    uvicorn = [python, "-m", "uvicorn", "--app-dir", str(POC_DIR), "--host", "127.0.0.1"]
    processes = [
        Process(
            "mock-ans",
            [
                python,
                "-m",
                "mock_ans",
                "--dir",
                str(layout.ans_dir),
                "serve",
                "--host",
                network.listen,
                "--port",
                str(layout.ans_port),
            ],
            layout.ans_port,
        ),
        Process(
            "invoice-agent",
            [*uvicorn, "--port", str(invoice.agent_port), "invoice_specialist.server:app"],
            invoice.agent_port,
            {
                **model_env,
                "INVOICE_SPECIALIST_A2A_HOST": "127.0.0.1",
                "INVOICE_SPECIALIST_A2A_PORT": str(invoice.agent_port),
            },
        ),
        Process(
            "root-agent",
            [*uvicorn, "--port", str(root.agent_port), "agent.server:app"],
            root.agent_port,
            {
                **model_env,
                "MAIN_AGENT_A2A_HOST": "127.0.0.1",
                "MAIN_AGENT_A2A_PORT": str(root.agent_port),
                "INVOICE_SPECIALIST_AGENT_CARD_URL": card_url,
            },
        ),
        Process(
            "plain-agent",
            [*uvicorn, "--port", str(layout.plain_agent_port), "plain_agent.server:app"],
            layout.plain_agent_port,
            {
                **model_env,
                "PLAIN_AGENT_A2A_HOST": "127.0.0.1",
                "PLAIN_AGENT_A2A_PORT": str(layout.plain_agent_port),
            },
        ),
        *(
            Process(
                f"{side.name}-sidecar",
                [python, "-m", "a2a_trust", "sidecar", "--config", str(layout.config_path(side))],
                side.local_port,
            )
            for side in layout.sides
        ),
    ]
    invoice_only = {"invoice-agent", "invoice-sidecar"}
    if side == "root":
        processes = [p for p in processes if p.name not in invoice_only]
    elif side == "invoice":
        processes = [p for p in processes if p.name in invoice_only]
    if network.tls == "proxy":
        processes.append(_caddy(layout))
    return processes


def start(layout: Layout, processes: Sequence[Process], timeout_s: float = 90.0) -> None:
    """Start ``processes`` and wait until each one's port accepts connections.

    Raises:
        ProcessError: If the PoC is already running, or a process exits or times out.
    """
    pids_file = layout.run_dir / PIDS_FILE
    if pids_file.exists():
        raise ProcessError("the PoC is already running; run stop first")
    layout.run_dir.mkdir(parents=True, exist_ok=True)
    started: dict[str, int] = {}
    try:
        for process in processes:
            started[process.name] = _launch(layout.run_dir, process).pid
            pids_file.write_text(json.dumps(started), encoding="utf-8")
            _wait_for_port(process, started[process.name], timeout_s)
    except ProcessError:
        stop(layout)
        raise


def stop(layout: Layout) -> list[str]:
    """End every recorded process; return their names."""
    pids_file = layout.run_dir / PIDS_FILE
    if not pids_file.exists():
        return []
    pids: dict[str, int] = json.loads(pids_file.read_text(encoding="utf-8"))
    for pid in reversed(list(pids.values())):
        _end(pid)
    pids_file.unlink()
    return list(pids)


def _caddy(layout: Layout) -> Process:
    """Return the Caddy process that ends incoming TLS for both sidecars."""
    caddy = shutil.which("caddy")
    if caddy is None:
        raise ProcessError(
            f"the proxy mode needs Caddy on PATH; or run it yourself with {layout.caddyfile_path}"
        )
    args = [caddy, "run", "--config", str(layout.caddyfile_path), "--adapter", "caddyfile"]
    return Process("caddy", args, layout.root.proxy_port)


def _launch(run_dir: Path, process: Process) -> subprocess.Popen[bytes]:
    """Start one process with its output in ``<name>.log``."""
    log = (run_dir / f"{process.name}.log").open("wb")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    return subprocess.Popen(
        list(process.args),
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, **process.env},
        cwd=POC_DIR,
        creationflags=flags,
        start_new_session=os.name != "nt",
    )


def _wait_for_port(process: Process, pid: int, timeout_s: float) -> None:
    """Wait until ``process.port`` accepts a connection; fail if the process is gone."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _port_open(process.port):
            return
        if not _alive(pid):
            raise ProcessError(f"{process.name} exited; see its log in the run folder")
        time.sleep(0.2)
    raise ProcessError(f"{process.name} did not start within {timeout_s:.0f} s")


def _port_open(port: int) -> bool:
    """Return whether something accepts connections on 127.0.0.1:``port``."""
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _alive(pid: int) -> bool:
    """Return whether process ``pid`` still runs."""
    if os.name == "nt":
        out = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True
        ).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _end(pid: int) -> None:
    """Ask process ``pid`` to stop; ignore one that is already gone."""
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
