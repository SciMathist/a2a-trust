"""Send ``https://`` calls through a TLS-originating proxy, as an httpx transport.

The proxy contract: the sidecar sends each request in plain HTTP to the proxy,
with the same method, path, query and body. The ``Host`` header names the real
target as ``host:port``. The proxy opens HTTPS to that target and checks its
certificate. Plain ``http://`` calls, for example to the local agent, go direct.

Every URL check in the sidecar runs on the real ``https://`` URL, before this
transport changes where the bytes go.
"""

from __future__ import annotations

import httpx

DEFAULT_HTTPS_PORT = 443


class OriginatingProxyTransport(httpx.AsyncBaseTransport):
    """Pass ``https://`` requests to a TLS-originating proxy; pass others on unchanged."""

    def __init__(self, inner: httpx.AsyncBaseTransport, proxy_url: str) -> None:
        """Send through ``inner``; ``proxy_url`` is the proxy's plain HTTP address."""
        self._inner = inner
        self._proxy = httpx.URL(proxy_url)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Rewrite an https request to the proxy, keeping its target in ``Host``."""
        if request.url.scheme == "https":
            port = request.url.port or DEFAULT_HTTPS_PORT
            request.headers["Host"] = f"{request.url.host}:{port}"
            request.url = request.url.copy_with(
                scheme=self._proxy.scheme, host=self._proxy.host, port=self._proxy.port
            )
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        """Close the inner transport."""
        await self._inner.aclose()
