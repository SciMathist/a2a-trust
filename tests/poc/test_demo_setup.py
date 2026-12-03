"""Test that ``demo setup`` creates the mock ANS, both identities and usable sidecar configs."""

import shutil
from pathlib import Path

import httpx
import pytest
from cryptography import x509

from a2a_trust.identity.names import ANSName
from a2a_trust.sidecar.app import build, wall_clock
from a2a_trust.sidecar.config import load_config
from demo.layout import PLAIN_HOST, ROGUE_HOST, Layout
from demo.processes import plan
from demo.setup import Network, load_network, setup


def test_setup_writes_configs_that_build_working_sidecars(tmp_path: Path) -> None:
    """Each config loads, names the other side as its only peer, and builds a sidecar."""
    layout = Layout(tmp_path)

    setup(layout)

    for side, peer in ((layout.root, layout.invoice), (layout.invoice, layout.root)):
        config = load_config(layout.config_path(side))
        assert config.ans_name == ANSName.parse(side.ans_name)
        assert config.peers[peer.host] == f"http://127.0.0.1:{peer.public_port}"
        assert config.timing.peer_recheck_ms == 5_000
        assert config.ledger_dir.resolve() == layout.ledger_dir(side).resolve()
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


def test_only_the_root_side_lists_the_plain_and_rogue_peers(tmp_path: Path) -> None:
    """The root sidecar may try the plain agent and the rogue; the invoice sidecar may not."""
    layout = Layout(tmp_path)
    setup(layout)

    root = load_config(layout.config_path(layout.root)).peers
    invoice = load_config(layout.config_path(layout.invoice)).peers

    assert set(root) == {layout.invoice.host, PLAIN_HOST, ROGUE_HOST}
    assert set(invoice) == {layout.root.host}


def test_sidecar_tls_mode_serves_https_and_trusts_the_dev_ca(tmp_path: Path) -> None:
    """In ``sidecar`` mode each sidecar serves HTTPS and trusts the dev CA for its peer."""
    layout = Layout(tmp_path)
    setup(layout, Network(tls="sidecar"))

    config = load_config(layout.config_path(layout.root))

    assert config.public_url == f"https://localhost:{layout.root.public_port}"
    assert config.peers[layout.invoice.host] == f"https://localhost:{layout.invoice.public_port}"
    assert config.tls_cert is not None and config.tls_cert.exists()
    assert config.tls_ca_file is not None and config.tls_ca_file.exists()
    assert load_network(layout).tls == "sidecar"


def test_proxy_tls_mode_writes_a_caddyfile_for_both_sides(tmp_path: Path) -> None:
    """In ``proxy`` mode the sidecars stay plain HTTP behind one Caddy site per side."""
    layout = Layout(tmp_path)
    setup(layout, Network(tls="proxy"))

    config = load_config(layout.config_path(layout.invoice))
    caddyfile = layout.caddyfile_path.read_text(encoding="utf-8")

    assert config.public_url == f"https://localhost:{layout.invoice.proxy_port}"
    assert config.tls_cert is None
    for side in layout.sides:
        assert f":{side.proxy_port} {{" in caddyfile
        assert f"reverse_proxy 127.0.0.1:{side.public_port}" in caddyfile


def test_unknown_tls_mode_is_refused(tmp_path: Path) -> None:
    """Only the three known modes are accepted."""
    with pytest.raises(ValueError):
        Network(tls="mtls")


TWO_MACHINES = Network(
    tls="sidecar",
    listen="0.0.0.0",
    urls={"root": "https://pc-a.lan:9101", "invoice": "https://pc-b.lan:9201"},
    ans_url="http://pc-a.lan:8900",
    tls_names=("pc-a.lan", "pc-b.lan"),
)


def test_two_machine_configs_use_the_real_addresses(tmp_path: Path) -> None:
    """Each side binds all interfaces, names the other by its real URL, and reaches mock ANS."""
    layout = Layout(tmp_path)
    setup(layout, TWO_MACHINES)

    root = load_config(layout.config_path(layout.root))
    invoice = load_config(layout.config_path(layout.invoice))

    assert (root.public_host, root.public_url) == ("0.0.0.0", "https://pc-a.lan:9101")
    assert root.peers[layout.invoice.host] == "https://pc-b.lan:9201"
    assert invoice.peers[layout.root.host] == "https://pc-a.lan:9101"
    assert invoice.tl_url == "http://pc-a.lan:8900"
    assert invoice.allow_insecure_http  # the mock ANS link is plain HTTP across machines


def test_dev_certificate_names_both_machines(tmp_path: Path) -> None:
    """The dev TLS certificate is valid for localhost and both machine names."""
    layout = Layout(tmp_path)
    setup(layout, TWO_MACHINES)

    cert = x509.load_pem_x509_certificate((layout.tls_dir / "cert.pem").read_bytes())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value

    assert {"localhost", "pc-a.lan", "pc-b.lan"} <= set(names.get_values_for_type(x509.DNSName))


def test_configs_still_work_after_copying_the_folders(tmp_path: Path) -> None:
    """Paths are relative, so copying the state to another machine keeps the configs valid."""
    layout = Layout(tmp_path / "a")
    setup(layout, TWO_MACHINES)
    copy = Layout(tmp_path / "b")
    for folder in (".pki", ".sidecar", ".ledger"):
        if (layout.base / folder).exists():
            shutil.copytree(layout.base / folder, copy.base / folder)

    config = load_config(copy.config_path(copy.invoice))

    expected = copy.identity_dir(copy.invoice) / "identity-key.pem"
    assert config.identity.key.resolve() == expected.resolve()
    build(config, httpx.AsyncClient(), wall_clock).store.close()


def test_start_side_picks_one_machines_processes(tmp_path: Path) -> None:
    """``root`` runs mock ANS, the root and plain agents and its sidecar; ``invoice`` the rest."""
    layout = Layout(tmp_path)
    setup(layout)

    root = {p.name for p in plan(layout, "scripted", "root")}
    invoice = {p.name for p in plan(layout, "scripted", "invoice")}

    assert root == {"mock-ans", "root-agent", "plain-agent", "root-sidecar"}
    assert invoice == {"invoice-agent", "invoice-sidecar"}
