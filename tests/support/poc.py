"""Find a free port range for a PoC run, so tests never collide with a running demo."""

from __future__ import annotations

import socket
from pathlib import Path

from demo.layout import Layout


def free_offset() -> int:
    """Return a port offset at which every PoC port is free on 127.0.0.1."""
    for offset in range(20_000, 40_000, 1_000):
        layout = Layout(Path("."), offset)
        ports = [layout.ans_port, layout.plain_agent_port, layout.rogue_port]
        ports += [p for s in layout.sides for p in (s.agent_port, s.public_port, s.local_port)]
        if all(_free(p) for p in ports):
            return offset
    raise RuntimeError("no free port range")


def _free(port: int) -> bool:
    """Return whether 127.0.0.1:``port`` can be bound now."""
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
        return True
