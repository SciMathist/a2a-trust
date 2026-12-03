"""Run ASGI apps on real local sockets, and a TLS-terminating reverse proxy for HTTPS tests."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .pki import make_key

HOP_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})


def free_port() -> int:
    """Return a TCP port that is free on 127.0.0.1 now."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def running(app: Any, port: int, tls: TlsFiles | None = None) -> AsyncIterator[None]:
    """Serve ``app`` on 127.0.0.1:``port`` (with TLS if given) for the ``with`` block."""
    config = uvicorn.Config(
        app,
        "127.0.0.1",
        port,
        log_level="warning",
        ssl_certfile=str(tls.cert) if tls else None,
        ssl_keyfile=str(tls.key) if tls else None,
    )
    async with serving(config):
        yield


@asynccontextmanager
async def serving(config: uvicorn.Config) -> AsyncIterator[None]:
    """Run a uvicorn server with ``config`` for the ``with`` block."""
    config.timeout_graceful_shutdown = 1
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:
        if task.done():
            task.result()
        await asyncio.sleep(0.01)
    try:
        yield
    finally:
        server.should_exit = True
        await task


@dataclass(frozen=True)
class TlsFiles:
    """A test CA and a server certificate for ``localhost`` and 127.0.0.1."""

    ca: Path
    cert: Path
    key: Path


def make_tls(folder: Path) -> TlsFiles:
    """Write a test CA and a localhost server certificate into ``folder``.

    TLS libraries check validity against the real clock, so these certificates
    are valid from one day before the wall-clock time to one day after it.
    """
    now = datetime.now(UTC)
    ca_key, server_key = make_key(901), make_key(902)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "A2A Trust Test TLS CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(2)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    files = TlsFiles(folder / "tls-ca.pem", folder / "tls-cert.pem", folder / "tls-key.pem")
    folder.mkdir(parents=True, exist_ok=True)
    files.ca.write_bytes(ca.public_bytes(Encoding.PEM))
    files.cert.write_bytes(server.public_bytes(Encoding.PEM))
    files.key.write_bytes(
        server_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return files


def reverse_proxy(upstream: str) -> Starlette:
    """Return an app that passes every request to ``upstream`` over plain HTTP, like Caddy."""

    async def forward(request: Request) -> Response:
        """Pass the request on and return the upstream answer with its headers."""
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_HEADERS}
        async with httpx.AsyncClient() as http:
            answer = await http.request(
                request.method,
                upstream + request.url.path,
                content=await request.body(),
                headers=headers,
            )
        out = {k: v for k, v in answer.headers.items() if k.lower() not in HOP_HEADERS}
        return Response(answer.content, answer.status_code, headers=out)

    return Starlette(routes=[Route("/{path:path}", forward, methods=["GET", "POST"])])


@dataclass
class OriginatingProxy:
    """A TLS-originating proxy: plain HTTP in, HTTPS out to the host named in ``Host``."""

    ca: Path
    targets: list[str]

    def app(self) -> Starlette:
        """Return the proxy's ASGI app; it checks servers against the test CA."""
        context = ssl.create_default_context(cafile=str(self.ca))

        async def forward(request: Request) -> Response:
            """Open HTTPS to the target and pass the request on."""
            target = request.headers["host"]
            self.targets.append(target)
            headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_HEADERS}
            async with httpx.AsyncClient(verify=context) as http:
                answer = await http.request(
                    request.method,
                    f"https://{target}{request.url.path}",
                    content=await request.body(),
                    headers=headers,
                )
            out = {k: v for k, v in answer.headers.items() if k.lower() not in HOP_HEADERS}
            return Response(answer.content, answer.status_code, headers=out)

        return Starlette(routes=[Route("/{path:path}", forward, methods=["GET", "POST"])])
