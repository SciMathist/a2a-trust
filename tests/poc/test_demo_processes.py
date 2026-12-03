"""Run the whole PoC as real processes with the scripted model: setup, start, ask, stop."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from support.poc import free_offset

from a2a_trust.ledger.records import EntryKind
from a2a_trust.ledger.store import FileLogStore
from demo.ask import ask
from demo.layout import Layout
from demo.processes import plan, start, stop
from demo.setup import setup

INVOICE = "Invoice INV-2026-7 from Acme. Total: 120.50 EUR"


@pytest.fixture
def running_poc(tmp_path: Path) -> Iterator[Layout]:
    """Set up and start the PoC with the scripted model; stop it afterwards."""
    layout = Layout(tmp_path, free_offset())
    setup(layout)
    start(layout, plan(layout, "scripted"))
    try:
        yield layout
    finally:
        stop(layout)


def _kinds(layout: Layout, name: str) -> list[str]:
    """Return the entry kinds in one side's ledger."""
    side = layout.root if name == "root" else layout.invoice
    records = FileLogStore(layout.ledger_dir(side) / "ledger.jsonl").read()
    return [r["kind"] for r in records if r["t"] == "entry"]


def test_ask_goes_through_both_sidecars(running_poc: Layout) -> None:
    """The root agent answers with the specialist's extraction, and both ledgers logged it."""
    layout = running_poc

    answer = ask(f"http://127.0.0.1:{layout.root.agent_port}/", INVOICE)

    assert json.loads(answer)["invoice_number"] == "INV-2026-7"
    assert _kinds(layout, "root")[:2] == [EntryKind.SEND.value, EntryKind.RECV.value]
    assert _kinds(layout, "invoice")[:2] == [EntryKind.RECV.value, EntryKind.SEND.value]


def test_stop_ends_every_process(running_poc: Layout) -> None:
    """After stop, no PoC port answers and the process list is gone."""
    layout = running_poc

    names = stop(layout)

    assert set(names) == {p.name for p in plan(layout, "scripted")}
    assert stop(layout) == []
