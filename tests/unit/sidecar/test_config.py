"""Test loading and validating the sidecar config."""

from pathlib import Path
from typing import Any

import pytest

from a2a_trust.ledger.settings import LedgerSettings
from a2a_trust.sidecar.config import ConfigError, SidecarTimings, load_config, parse_config

BASE = Path("/etc/sidecar")
TOML = """
ans_name = "ans://v1.0.0.invoice.agents.example"
agent_id = "agent-1"
agent_url = "http://127.0.0.1:8001"
public_url = "https://invoice.example.org/"
public_port = 9101
local_port = 9102
ledger_dir = "ledger"
tl_url = "http://localhost:8900"

[identity]
key = "identity-key.pem"
chain = "identity-chain.pem"
trust_root = "root-cert.pem"

[peers]
"assistant.agents.example" = "https://assistant.example.org"

[ledger]
ack_delay_ms = 250

[timing]
http_timeout_ms = 300000
"""


def _valid() -> dict[str, Any]:
    """Return a valid config as a parsed TOML mapping."""
    return {
        "ans_name": "ans://v1.0.0.invoice.agents.example",
        "agent_id": "agent-1",
        "agent_url": "http://127.0.0.1:8001",
        "public_url": "https://invoice.example.org",
        "public_port": 9101,
        "local_port": 9102,
        "ledger_dir": "ledger",
        "tl_url": "http://localhost:8900",
        "identity": {"key": "k.pem", "chain": "c.pem", "trust_root": "r.pem"},
        "peers": {"assistant.agents.example": "http://127.0.0.1:9201"},
    }


def test_load_a_full_file(tmp_path: Path) -> None:
    """A complete file loads, with paths resolved next to the file."""
    path = tmp_path / "sidecar.toml"
    path.write_text(TOML, encoding="utf-8")

    config = load_config(path)

    assert str(config.ans_name) == "ans://v1.0.0.invoice.agents.example"
    assert config.public_url == "https://invoice.example.org"
    assert config.public_host == "127.0.0.1"
    assert config.identity.chain == tmp_path / "identity-chain.pem"
    assert config.ledger_dir == tmp_path / "ledger"
    assert config.ledger == LedgerSettings(ack_delay_ms=250)
    assert config.timing == SidecarTimings(http_timeout_ms=300_000)
    assert config.peers == {"assistant.agents.example": "https://assistant.example.org"}
    assert (config.tls_ca_file, config.tls_cert, config.tls_key) == (None, None, None)
    assert config.outbound_proxy is None


def test_tls_and_outbound_proxy_settings() -> None:
    """The TLS files resolve next to the config; the proxy URL is kept."""
    data = {
        **_valid(),
        "tls_cert": "tls/cert.pem",
        "tls_key": "tls/key.pem",
        "outbound_proxy": "http://127.0.0.1:7000",
    }

    config = parse_config(data, BASE)

    assert config.tls_cert == BASE / "tls/cert.pem"
    assert config.tls_key == BASE / "tls/key.pem"
    assert config.outbound_proxy == "http://127.0.0.1:7000"


def test_unreadable_toml_is_a_config_error(tmp_path: Path) -> None:
    """Broken TOML raises ``ConfigError``."""
    path = tmp_path / "bad.toml"
    path.write_text("ans_name = ", encoding="utf-8")

    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize(
    "change",
    [
        {"public_url": "http://invoice.example.org"},
        {"tl_url": "http://ans.example.org"},
        {"peers": {"assistant.agents.example": "http://10.0.0.5:9201"}},
    ],
)
def test_plain_http_to_another_machine_is_refused(change: dict[str, Any]) -> None:
    """Plain http is refused for non-loopback hosts by default."""
    with pytest.raises(ConfigError, match="allow_insecure_http"):
        parse_config({**_valid(), **change}, BASE)


def test_plain_http_to_another_machine_can_be_allowed() -> None:
    """``allow_insecure_http`` permits plain http on a trusted network."""
    config = parse_config(
        {**_valid(), "public_url": "http://10.0.0.4:9101", "allow_insecure_http": True}, BASE
    )

    assert config.public_url == "http://10.0.0.4:9101"


@pytest.mark.parametrize(
    "change",
    [
        {"agent_url": "http://10.0.0.4:8001"},
        {"ans_name": "invoice.agents.example"},
        {"public_port": 70000},
        {"local_port": True},
        {"peers": {"not a host": "http://127.0.0.1:1"}},
        {"peers": {"assistant.agents.example": 5}},
        {"tl_url": "ftp://ans.example.org"},
        {"ledger": {"ack_delay_ms": 0}},
        {"ledger": {"bogus": 1}},
        {"timing": {"tick_ms": 0}},
        {"timing": {"http_timeout_s": 5}},
        {"identity": {"key": "k.pem", "chain": "c.pem"}},
        {"publc_url": "https://typo.example.org"},
        {"tls_cert": "cert.pem"},
        {"tls_key": "key.pem"},
        {"outbound_proxy": "http://10.0.0.9:7000"},
    ],
)
def test_wrong_settings_are_refused(change: dict[str, Any]) -> None:
    """Wrong, unknown or missing settings raise ``ConfigError``."""
    with pytest.raises(ConfigError):
        parse_config({**_valid(), **change}, BASE)


def test_missing_setting_is_refused() -> None:
    """A required setting may not be left out."""
    data = _valid()
    del data["public_url"]

    with pytest.raises(ConfigError, match="public_url"):
        parse_config(data, BASE)


def test_timings_default_when_the_table_is_absent() -> None:
    """Without a ``[timing]`` table the defaults apply."""
    assert parse_config(_valid(), BASE).timing == SidecarTimings()
