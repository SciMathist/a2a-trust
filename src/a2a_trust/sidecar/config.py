"""Load and validate the sidecar configuration from TOML.

Relative paths resolve against the directory of the config file. Plain ``http://``
URLs are allowed only for loopback hosts, unless ``allow_insecure_http`` is true.

TLS is optional at both ends, so a deployment can choose:

- ``tls_cert`` and ``tls_key``: the sidecar serves HTTPS itself. Without them,
  it serves plain HTTP, for localhost or behind a TLS-terminating proxy.
- ``outbound_proxy``: a TLS-originating proxy makes the HTTPS connections.
  Without it, the sidecar makes them itself and checks the server certificate.
"""

from __future__ import annotations

import ipaddress
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from a2a_trust.extension import ExtensionError, check_url
from a2a_trust.identity.names import ANSName, InvalidANSNameError
from a2a_trust.ledger.settings import LedgerSettings

_TOP_KEYS = frozenset(
    {
        "ans_name",
        "agent_id",
        "agent_url",
        "public_url",
        "public_host",
        "public_port",
        "local_port",
        "ledger_dir",
        "tl_url",
        "tls_ca_file",
        "tls_cert",
        "tls_key",
        "outbound_proxy",
        "allow_insecure_http",
        "identity",
        "peers",
        "ledger",
        "timing",
    }
)
_IDENTITY_KEYS_ORDER = ("key", "chain", "trust_root")
_IDENTITY_KEYS = frozenset(_IDENTITY_KEYS_ORDER)


class ConfigError(ValueError):
    """Raised when the sidecar configuration is invalid."""


@dataclass(frozen=True)
class SidecarTimings:
    """Sidecar timing outside the ledger protocol, in whole milliseconds."""

    http_timeout_ms: int = 120_000
    """Longest wait for any HTTP answer, including a slow agent's reply."""
    peer_recheck_ms: int = 60_000
    """Verify a cached peer's card, certificate and ANS status again after this long."""
    tick_ms: int = 100
    """Run the ledger timers this often."""

    def __post_init__(self) -> None:
        """Require positive integers.

        Raises:
            ValueError: If a value is out of range.
        """
        values = (self.http_timeout_ms, self.peer_recheck_ms, self.tick_ms)
        if any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in values):
            raise ValueError("timings must be positive integers")


@dataclass(frozen=True)
class IdentityFiles:
    """Paths to the agent's identity key, its certificate chain and the ANS trust root."""

    key: Path
    chain: Path
    trust_root: Path


@dataclass(frozen=True)
class SidecarConfig:
    """The validated settings of one sidecar."""

    ans_name: ANSName
    agent_id: str
    agent_url: str
    """The agent's own A2A server, on a loopback host."""
    public_url: str
    """The address peers use; written into the published card."""
    public_host: str
    public_port: int
    local_port: int
    """The agent's port into the sidecar; always bound to 127.0.0.1."""
    ledger_dir: Path
    tl_url: str
    tls_ca_file: Path | None
    """A private CA to trust in addition to the system CAs."""
    tls_cert: Path | None
    """Serve the public listener over HTTPS with this certificate chain."""
    tls_key: Path | None
    """The private key for ``tls_cert``."""
    outbound_proxy: str | None
    """Send every ``https://`` call in plain HTTP to this TLS-originating proxy."""
    allow_insecure_http: bool
    identity: IdentityFiles
    peers: Mapping[str, str]
    """Peer agent host to the base URL of that peer's sidecar."""
    ledger: LedgerSettings
    timing: SidecarTimings


def load_config(path: Path) -> SidecarConfig:
    """Read and validate the TOML config file at ``path``.

    Raises:
        ConfigError: If the file is not valid TOML or a setting is wrong.
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read config: {exc}") from exc
    return parse_config(data, path.parent)


def parse_config(data: Mapping[str, Any], base_dir: Path) -> SidecarConfig:
    """Validate a parsed config, resolving relative paths against ``base_dir``.

    Raises:
        ConfigError: If a setting is missing, unknown or wrong.
    """
    _only(data, _TOP_KEYS, "config")
    insecure = _get(data, "allow_insecure_http", bool, False)
    agent_url = _url(_get(data, "agent_url", str), insecure=False)
    if not _is_loopback(agent_url):
        raise ConfigError("agent_url must be on a loopback host")
    identity = _table(data, "identity")
    _only(identity, _IDENTITY_KEYS, "identity")
    ca_file = _get(data, "tls_ca_file", str, "")
    tls_cert = _get(data, "tls_cert", str, "")
    tls_key = _get(data, "tls_key", str, "")
    if bool(tls_cert) != bool(tls_key):
        raise ConfigError("set both tls_cert and tls_key, or neither")
    proxy = _get(data, "outbound_proxy", str, "")
    return SidecarConfig(
        ans_name=_ans_name(_get(data, "ans_name", str)),
        agent_id=_get(data, "agent_id", str),
        agent_url=agent_url,
        public_url=_url(_get(data, "public_url", str), insecure),
        public_host=_get(data, "public_host", str, "127.0.0.1"),
        public_port=_port(_get(data, "public_port", int)),
        local_port=_port(_get(data, "local_port", int)),
        ledger_dir=base_dir / _get(data, "ledger_dir", str),
        tl_url=_url(_get(data, "tl_url", str), insecure),
        tls_ca_file=base_dir / ca_file if ca_file else None,
        tls_cert=base_dir / tls_cert if tls_cert else None,
        tls_key=base_dir / tls_key if tls_key else None,
        outbound_proxy=_url(proxy, insecure) if proxy else None,
        allow_insecure_http=insecure,
        identity=IdentityFiles(*(base_dir / _get(identity, k, str) for k in _IDENTITY_KEYS_ORDER)),
        peers=_peers(_table(data, "peers"), insecure),
        ledger=_ledger(_table(data, "ledger", required=False)),
        timing=_timing(_table(data, "timing", required=False)),
    )


def _get(table: Mapping[str, Any], key: str, kind: type, default: Any = None) -> Any:
    """Return ``table[key]`` checked to be of ``kind``, or ``default`` when allowed."""
    if key not in table:
        if default is None:
            raise ConfigError(f"missing setting: {key}")
        return default
    value = table[key]
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ConfigError(f"{key} must be a {kind.__name__}")
    return value


def _table(data: Mapping[str, Any], key: str, *, required: bool = True) -> Mapping[str, Any]:
    """Return the sub-table ``key``, or an empty one if it is optional and absent."""
    if key not in data and not required:
        return {}
    return _get(data, key, dict)


def _only(table: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    """Refuse keys in ``table`` that are not in ``allowed``, to catch typos."""
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"unknown settings in {where}: {', '.join(unknown)}")


def _ans_name(text: str) -> ANSName:
    """Parse the agent's ANSName."""
    try:
        return ANSName.parse(text)
    except InvalidANSNameError as exc:
        raise ConfigError("ans_name is not an ANSName") from exc


def _port(value: int) -> int:
    """Return ``value`` if it is a TCP port number."""
    if not 1 <= value <= 65535:
        raise ConfigError("port out of range")
    return value


def _url(url: str, insecure: bool) -> str:
    """Return ``url`` if valid, and https unless the host is loopback or ``insecure``."""
    try:
        check_url(url)
    except ExtensionError as exc:
        raise ConfigError(f"bad URL {url!r}: {exc}") from exc
    if urlsplit(url).scheme == "http" and not (insecure or _is_loopback(url)):
        raise ConfigError(f"{url!r} uses plain http to another machine; set allow_insecure_http")
    return url.rstrip("/")


def _is_loopback(url: str) -> bool:
    """Return whether the host of ``url`` is this machine."""
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _peers(table: Mapping[str, Any], insecure: bool) -> dict[str, str]:
    """Validate the peer map of agent host to sidecar URL."""
    peers = {}
    for host, url in table.items():
        try:
            ANSName(0, 0, 0, host)
        except InvalidANSNameError as exc:
            raise ConfigError(f"peer name {host!r} is not an agent host") from exc
        if not isinstance(url, str):
            raise ConfigError(f"peer {host} URL must be a str")
        peers[host] = _url(url, insecure)
    return peers


def _ledger(table: Mapping[str, Any]) -> LedgerSettings:
    """Build the ledger timings from the optional ``[ledger]`` table."""
    _only(table, frozenset(f.name for f in fields(LedgerSettings)), "ledger")
    try:
        return LedgerSettings(**table)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"bad ledger settings: {exc}") from exc


def _timing(table: Mapping[str, Any]) -> SidecarTimings:
    """Build the sidecar timings from the optional ``[timing]`` table."""
    _only(table, frozenset(f.name for f in fields(SidecarTimings)), "timing")
    try:
        return SidecarTimings(**table)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"bad timing settings: {exc}") from exc
