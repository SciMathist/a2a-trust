"""Run the PoC over HTTPS as real processes: TLS in the sidecars, or Caddy in front."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest
from support.poc import free_offset

from demo.ask import ask
from demo.audit import audit_side, summary
from demo.layout import Layout
from demo.processes import ProcessError, plan, start, stop
from demo.scenarios import SAMPLE_INVOICE, plain_caller
from demo.setup import Network, setup


def test_exchange_over_https_with_tls_in_the_sidecars(tmp_path: Path) -> None:
    """The request and reply cross HTTPS links, both logs audit clean, plain callers fail."""
    layout = Layout(tmp_path, free_offset())
    setup(layout, Network(tls="sidecar"))
    start(layout, plan(layout, "scripted"))
    try:
        answer = ask(f"http://127.0.0.1:{layout.root.agent_port}/", SAMPLE_INVOICE)
        time.sleep(2)
        reports = [audit_side(layout, side) for side in layout.sides]
        refusal = plain_caller(layout)
    finally:
        stop(layout)

    assert json.loads(answer)["invoice_number"] == "INV-2026-7"
    assert all(r.clean for r in reports), [summary(r) for r in reports]
    assert refusal.passed, refusal.detail


@pytest.mark.skipif(shutil.which("caddy") is not None, reason="Caddy is installed")
def test_proxy_mode_without_caddy_says_what_to_do(tmp_path: Path) -> None:
    """Without Caddy on PATH, starting the proxy mode fails with a clear message."""
    layout = Layout(tmp_path, free_offset())
    setup(layout, Network(tls="proxy"))

    with pytest.raises(ProcessError, match="Caddy"):
        plan(layout, "scripted")


@pytest.mark.skipif(shutil.which("caddy") is None, reason="Caddy is not installed")
def test_exchange_through_caddy(tmp_path: Path) -> None:
    """With Caddy in front of both sidecars, the exchange works and both logs audit clean."""
    layout = Layout(tmp_path, free_offset())
    setup(layout, Network(tls="proxy"))
    start(layout, plan(layout, "scripted"))
    try:
        answer = ask(f"http://127.0.0.1:{layout.root.agent_port}/", SAMPLE_INVOICE)
        time.sleep(2)
        reports = [audit_side(layout, side) for side in layout.sides]
    finally:
        stop(layout)

    assert json.loads(answer)["invoice_number"] == "INV-2026-7"
    assert all(r.clean for r in reports), [summary(r) for r in reports]
