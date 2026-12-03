"""Test building a sidecar from its config: identity checks and restart."""

from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from starlette.applications import Starlette
from support.agents import A, B
from support.clock import FakeClock
from support.pki import NOW
from support.sidecars import PORTS, Pair, rpc, side_config

from a2a_trust.identity.status import StaticStatusClient
from a2a_trust.ledger.records import EntryKind
from a2a_trust.sidecar.app import (
    build,
    local_server_config,
    make_http_client,
    public_server_config,
)
from a2a_trust.sidecar.config import ConfigError

pytestmark = pytest.mark.anyio
CLOCK = FakeClock(int(NOW.timestamp() * 1000))


def test_key_that_does_not_match_the_certificate_is_refused(tmp_path: Path) -> None:
    """The sidecar will not start with another agent's key."""
    config = side_config(A, "alpha", "beta", tmp_path)
    other = B.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    config.identity.key.write_bytes(other)

    with pytest.raises(ConfigError, match="does not match"):
        build(config, httpx.AsyncClient(), CLOCK, StaticStatusClient({}))


def test_certificate_for_another_name_is_refused(tmp_path: Path) -> None:
    """The certificate must carry the configured ANSName."""
    config = side_config(A, "alpha", "beta", tmp_path)
    config.identity.chain.write_bytes(B.identity.certificate.public_bytes(Encoding.PEM))

    with pytest.raises(ConfigError, match="another agent"):
        build(config, httpx.AsyncClient(), CLOCK, StaticStatusClient({}))


def test_missing_identity_file_is_refused(tmp_path: Path) -> None:
    """A missing key file is a config error."""
    config = side_config(A, "alpha", "beta", tmp_path)
    config.identity.key.unlink()

    with pytest.raises(ConfigError, match="identity files"):
        build(config, httpx.AsyncClient(), CLOCK, StaticStatusClient({}))


async def test_restart_gives_up_on_unreceipted_messages(pair: Pair) -> None:
    """After a restart, alpha logs a TIMEOUT for a message beta never receipted."""
    await pair.beta_goes_down()
    await pair.send(rpc())
    pair.alpha.sidecar.store.close()

    restarted = build(pair.alpha.config, pair.http, pair.clock, StaticStatusClient({}))
    await restarted.node.restart()
    await restarted.node.drain()
    kinds = [r["kind"] for r in restarted.store.read() if r["t"] == "entry"]
    restarted.store.close()

    assert kinds == [EntryKind.SEND.value, EntryKind.TIMEOUT.value]
    assert PORTS["beta"][1] in pair.router.down


def test_public_listener_serves_https_when_tls_files_are_set(tmp_path: Path) -> None:
    """``tls_cert`` and ``tls_key`` go to the public server; the local one stays plain."""
    config = replace(
        side_config(A, "alpha", "beta", tmp_path),
        tls_cert=tmp_path / "cert.pem",
        tls_key=tmp_path / "key.pem",
    )
    app = Starlette()

    public, local = public_server_config(config, app), local_server_config(config, app)

    assert (public.ssl_certfile, public.ssl_keyfile) == (
        str(tmp_path / "cert.pem"),
        str(tmp_path / "key.pem"),
    )
    assert (local.host, local.ssl_certfile) == ("127.0.0.1", None)


def test_public_listener_is_plain_without_tls_files(tmp_path: Path) -> None:
    """Without TLS files the public listener serves plain HTTP, for a proxy or localhost."""
    config = side_config(A, "alpha", "beta", tmp_path)

    assert public_server_config(config, Starlette()).ssl_certfile is None


async def test_http_timeout_comes_from_the_config(tmp_path: Path) -> None:
    """``http_timeout_ms`` sets the client's timeout, with or without an outbound proxy."""
    base = side_config(A, "alpha", "beta", tmp_path)
    timing = replace(base.timing, http_timeout_ms=300_000)
    for config in (
        replace(base, timing=timing),
        replace(base, timing=timing, outbound_proxy="http://127.0.0.1:7000"),
    ):
        async with make_http_client(config) as http:
            assert http.timeout.read == 300.0
