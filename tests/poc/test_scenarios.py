"""Run every refusal scenario against the PoC as real processes, with the scripted model."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from support.poc import free_offset

from demo.layout import Layout
from demo.processes import plan, start, stop
from demo.scenarios import plain_caller, plain_peer, revoked, untrusted_ca
from demo.setup import setup


@pytest.fixture(scope="module")
def running_poc(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Layout]:
    """Set up and start one PoC for the module; stop it afterwards."""
    layout = Layout(tmp_path_factory.mktemp("poc"), free_offset())
    setup(layout)
    start(layout, plan(layout, "scripted"))
    try:
        yield layout
    finally:
        stop(layout)


def test_root_sidecar_refuses_the_plain_agent(running_poc: Layout) -> None:
    """A peer without the extension is refused before anything is logged."""
    outcome = plain_peer(running_poc)

    assert outcome.passed, outcome.detail


def test_invoice_sidecar_refuses_a_request_without_an_envelope(running_poc: Layout) -> None:
    """A plain A2A request never reaches the invoice agent, and nothing is logged."""
    outcome = plain_caller(running_poc)

    assert outcome.passed, outcome.detail


def test_root_sidecar_refuses_a_certificate_from_an_untrusted_ca(running_poc: Layout) -> None:
    """A peer with a correct card but a foreign CA is refused."""
    outcome = untrusted_ca(running_poc)

    assert outcome.passed, outcome.detail


def test_root_sidecar_refuses_the_invoice_agent_once_revoked(running_poc: Layout) -> None:
    """After revocation in mock ANS, the next status check refuses the peer. Runs last."""
    outcome = revoked(running_poc)

    assert outcome.passed, outcome.detail
