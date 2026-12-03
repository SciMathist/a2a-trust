"""Test that the sidecar's HTTP client checks TLS server certificates."""

from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from support.agents import A
from support.servers import free_port, make_tls, running
from support.sidecars import StubAgent, side_config

from a2a_trust.sidecar.app import make_http_client

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("trusted", [True, False])
async def test_server_certificate_must_chain_to_a_trusted_ca(tmp_path: Path, trusted: bool) -> None:
    """With the test CA in ``tls_ca_file`` the call works; without it, it is refused."""
    tls = make_tls(tmp_path / "tls")
    config = side_config(A, "alpha", "beta", tmp_path / "alpha")
    if trusted:
        config = replace(config, tls_ca_file=tls.ca)
    port = free_port()

    async with running(StubAgent("x", port).app(), port, tls), make_http_client(config) as http:
        url = f"https://localhost:{port}/.well-known/agent-card.json"
        if trusted:
            assert (await http.get(url)).status_code == 200
        else:
            with pytest.raises(httpx.ConnectError):
                await http.get(url)
