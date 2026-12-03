"""Test that ``demo setup`` creates the mock ANS, both identities and usable sidecar configs."""

from pathlib import Path

import httpx
import pytest

from a2a_trust.identity.names import ANSName
from a2a_trust.sidecar.app import build, wall_clock
from a2a_trust.sidecar.config import load_config
from demo.layout import Layout
from demo.setup import setup


def test_setup_writes_configs_that_build_working_sidecars(tmp_path: Path) -> None:
    """Each config loads, names the other side as its only peer, and builds a sidecar."""
    layout = Layout(tmp_path)

    setup(layout)

    for side, peer in ((layout.root, layout.invoice), (layout.invoice, layout.root)):
        config = load_config(layout.config_path(side))
        assert config.ans_name == ANSName.parse(side.ans_name)
        assert config.peers == {peer.host: f"http://127.0.0.1:{peer.public_port}"}
        assert config.ledger_dir == layout.ledger_dir(side)
        sidecar = build(config, httpx.AsyncClient(), wall_clock)
        sidecar.store.close()


def test_setup_refuses_to_overwrite(tmp_path: Path) -> None:
    """A second setup stops instead of replacing keys."""
    layout = Layout(tmp_path)
    setup(layout)

    with pytest.raises(FileExistsError):
        setup(layout)


def test_the_two_agents_have_different_keys(tmp_path: Path) -> None:
    """Each agent gets its own identity key."""
    layout = Layout(tmp_path)
    setup(layout)

    keys = {(layout.identity_dir(s) / "identity-key.pem").read_bytes() for s in layout.sides}

    assert len(keys) == 2
