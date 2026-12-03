"""Test sending https calls through a TLS-originating proxy."""

import httpx
import pytest

from a2a_trust.sidecar.transport import OriginatingProxyTransport

pytestmark = pytest.mark.anyio
PROXY = "http://127.0.0.1:7000"


async def _seen(url: str) -> httpx.Request:
    """Send a POST to ``url`` through the transport; return what reached the wire."""
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        """Keep the request and answer it."""
        seen.append(request)
        return httpx.Response(200)

    transport = OriginatingProxyTransport(httpx.MockTransport(record), PROXY)
    async with httpx.AsyncClient(transport=transport) as http:
        await http.post(url, content=b"body", headers={"X-Test": "1"})
    return seen[0]


async def test_https_call_goes_to_the_proxy_with_the_target_in_host() -> None:
    """The proxy gets plain HTTP with the same path, query, headers and body."""
    request = await _seen("https://beta.example.org:8443/a2a-trust/ledger?x=1")

    assert str(request.url) == "http://127.0.0.1:7000/a2a-trust/ledger?x=1"
    assert request.headers["Host"] == "beta.example.org:8443"
    assert request.headers["X-Test"] == "1"
    assert request.content == b"body"


async def test_default_https_port_is_named() -> None:
    """A URL without a port names port 443 in ``Host``."""
    request = await _seen("https://beta.example.org/")

    assert request.headers["Host"] == "beta.example.org:443"


async def test_plain_http_call_goes_direct() -> None:
    """Calls to the local agent are not sent to the proxy."""
    request = await _seen("http://127.0.0.1:8001/")

    assert str(request.url) == "http://127.0.0.1:8001/"
