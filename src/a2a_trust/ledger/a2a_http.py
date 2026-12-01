"""5 Wiring into A2A over HTTP.

The sidecar is the only network path in and out of the agent:

* `LedgerMiddleware` wraps the agent's ASGI app (inbound). It logs the
  request before the app sees it, buffers the app's response, logs the
  response and attaches its envelope before any byte leaves.
* `LedgerTransport` wraps the httpx transport the agent uses to call peers
  (outbound). It logs the request before it leaves and logs the response
  before the agent sees it.

Envelopes travel in the `a2a-ledger` HTTP header, so A2A payloads are
untouched. A request and its response are one HTTP exchange, so the response
envelope carries the ack for the request and no extra message is needed. The
ack-only endpoint is used only for messages that get no reply: the response
itself, when the caller sends nothing more within ACK_DELAY, and
ack-before-acting.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from .ledger import Ledger
from .records import Envelope
from .settings import LedgerSettings, Signer
from .sidecar import LedgerRejected, Sidecar, TimeoutPolicy

log = logging.getLogger(__name__)

ENVELOPE_HEADER = "a2a-ledger"
WELL_KNOWN_PATH = "/.well-known/a2a-ledger.json"
ACK_PATH = "/a2a-ledger/ack"

ConvOf = Callable[[bytes], str]

_ack_first: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "a2a_ledger_ack_first", default=False
)


@contextlib.contextmanager
def ack_first() -> Iterator[None]:
    """Outbound messages sent inside this block ask the peer to ack before
    its agent sees the payload. Use it for high-stakes requests.
    """
    token = _ack_first.set(True)
    try:
        yield
    finally:
        _ack_first.reset(token)


def default_conv(body: bytes) -> str:
    """One conversation per peer pair, so a receipt can ride on any later
    request to that peer. Pass your own `conv_of` to split by A2A context.
    """
    return "default"


class LedgerTransportError(httpx.TransportError):
    """The peer's reply had no valid receipt. It never reaches the agent."""


class LedgerRuntime:
    """One agent's ledger identity, built lazily on first use so importing an
    app never touches the disk.
    """

    def __init__(
        self,
        agent_id: str,
        *,
        ledger_dir: Path | str | None = None,
        settings: LedgerSettings | None = None,
        public_url: str | None = None,
        on_timeout: TimeoutPolicy | None = None,
        ack_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.ledger_dir = Path(ledger_dir or os.getenv("A2A_LEDGER_DIR", ".ledger"))
        self.settings = settings
        self.public_url = public_url.rstrip("/") if public_url else None
        self.on_timeout = on_timeout
        self.ack_transport = ack_transport  # override for tests / custom TLS
        self.ack_urls: dict[str, str] = {}
        self._sidecar: Sidecar | None = None

    @property
    def sidecar(self) -> Sidecar:
        if self._sidecar is None:
            base = self.ledger_dir / self.agent_id
            signer = Signer.load_or_create(base / "key.ed25519")
            ledger = Ledger(
                base / "ledger.jsonl",
                signer,
                self.settings or LedgerSettings.from_env(),
            )
            self._sidecar = Sidecar(
                self.agent_id,
                ledger,
                deliver_ack=self._deliver_ack,
                on_timeout=self.on_timeout,
            )
        return self._sidecar

    @property
    def reply_to(self) -> str | None:
        return f"{self.public_url}{ACK_PATH}" if self.public_url else None

    def info(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "public_key": self.sidecar.signer.public_hex,
            "ack_path": ACK_PATH,
        }

    def wrap(self, app: Any, *, require_envelope: bool | None = None) -> LedgerMiddleware:
        return LedgerMiddleware(app, self, require_envelope=require_envelope)

    def transport(
        self,
        inner: httpx.AsyncBaseTransport | None = None,
        *,
        conv_of: ConvOf = default_conv,
    ) -> LedgerTransport:
        return LedgerTransport(self, inner, conv_of=conv_of)

    def http_client(self, *, timeout: float = 600.0, **kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport(), timeout=timeout, **kwargs)

    async def close(self) -> None:
        if self._sidecar is not None:
            await self._sidecar.stop()
            self._sidecar.ledger.close()
            self._sidecar = None

    async def _deliver_ack(self, peer: str, env: Envelope) -> None:
        url = self.ack_urls.get(peer) or self.sidecar.reply_to.get(peer)
        if not url:
            raise RuntimeError(f"no ack endpoint known for {peer!r}")
        async with httpx.AsyncClient(transport=self.ack_transport, timeout=10.0) as c:
            r = await c.post(url, headers={ENVELOPE_HEADER: env.encode()}, content=b"")
            r.raise_for_status()


# -- inbound -----------------------------------------------------------------


def _header(scope: dict[str, Any], name: str) -> str | None:
    key = name.encode("latin-1")
    for k, v in scope.get("headers", []):
        if k.lower() == key:
            return v.decode("latin-1")
    return None


async def _read_body(receive: Callable) -> bytes:
    chunks = []
    while True:
        msg = await receive()
        if msg["type"] == "http.disconnect":
            break
        chunks.append(msg.get("body", b""))
        if not msg.get("more_body", False):
            break
    return b"".join(chunks)


async def _send_plain(send: Callable, status: int, body: bytes, headers=(), ctype=b"text/plain") -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", ctype),
                (b"content-length", str(len(body)).encode()),
                *headers,
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class LedgerMiddleware:
    def __init__(self, app: Any, runtime: LedgerRuntime, *, require_envelope: bool | None = None) -> None:
        self.app = app
        self.runtime = runtime
        if require_envelope is None:
            require_envelope = os.getenv("A2A_LEDGER_ALLOW_UNSIGNED", "") != "1"
        self.require_envelope = require_envelope

    def __getattr__(self, name: str) -> Any:
        # Let callers reach the wrapped Starlette app (e.g. app.state, routes).
        return getattr(self.app, name)

    async def __call__(self, scope: dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        method, path = scope["method"], scope["path"]

        if path == WELL_KNOWN_PATH and method == "GET":
            body = json.dumps(self.runtime.info()).encode()
            return await _send_plain(send, 200, body, ctype=b"application/json")
        if path == ACK_PATH and method == "POST":
            return await self._ack_only(scope, receive, send)
        if method != "POST":
            return await self.app(scope, receive, send)

        body = await _read_body(receive)
        raw = _header(scope, ENVELOPE_HEADER)
        if raw is None:
            if self.require_envelope:
                return await _send_plain(send, 428, b"a2a-ledger envelope required")
            return await self.app(scope, _replay(body, receive), send)

        try:
            env = Envelope.decode(raw)
            sidecar = self.runtime.sidecar
            await sidecar.receive(env, body, reply_expected=True)
        except LedgerRejected as e:
            return await _send_plain(send, e.status, str(e).encode())
        except Exception as e:
            return await _send_plain(send, 400, f"bad envelope: {e}".encode())

        # From here the request is logged, so we owe a receipted response.
        if env.ack_first:
            try:
                await sidecar.ack_now(env.sender, env.conv)
            except Exception:
                log.warning("ack-first receipt to %s failed; not acting", env.sender, exc_info=True)
                return await self._respond(
                    send, env, 503, [(b"content-type", b"text/plain")],
                    b"ack-first receipt could not be delivered",
                )

        status, headers, chunks = 500, [], []

        async def capture(msg: dict[str, Any]) -> None:
            nonlocal status, headers
            if msg["type"] == "http.response.start":
                status, headers = msg["status"], list(msg.get("headers", []))
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        try:
            await self.app(scope, _replay(body, receive), capture)
        except Exception:
            log.exception("agent app failed")
            status, headers, chunks = 500, [(b"content-type", b"text/plain")], [b"internal error"]

        await self._respond(send, env, status, headers, b"".join(chunks))

    async def _respond(self, send: Callable, req: Envelope, status: int, headers: list, body: bytes) -> None:
        out = await self.runtime.sidecar.send(req.sender, req.conv, body)
        kept = [(k, v) for k, v in headers if k.lower() not in (b"content-length", b"transfer-encoding")]
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    *kept,
                    (b"content-length", str(len(body)).encode()),
                    (ENVELOPE_HEADER.encode(), out.encode().encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _ack_only(self, scope: dict[str, Any], receive: Callable, send: Callable) -> None:
        body = await _read_body(receive)
        raw = _header(scope, ENVELOPE_HEADER)
        if raw is None:
            return await _send_plain(send, 428, b"a2a-ledger envelope required")
        try:
            env = Envelope.decode(raw)
            if env.kind != "ack":
                raise LedgerRejected("only ack-only envelopes go to the ack endpoint")
            await self.runtime.sidecar.receive(env, body)
        except LedgerRejected as e:
            return await _send_plain(send, e.status, str(e).encode())
        except Exception as e:
            return await _send_plain(send, 400, f"bad envelope: {e}".encode())
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})


def _replay(body: bytes, receive: Callable) -> Callable:
    sent = False

    async def replay() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()  # later calls wait for disconnect as usual

    return replay


# -- outbound ----------------------------------------------------------------


@dataclass(frozen=True)
class PeerInfo:
    agent_id: str
    public_key: str
    ack_url: str


class LedgerTransport(httpx.AsyncBaseTransport):
    def __init__(
        self,
        runtime: LedgerRuntime,
        inner: httpx.AsyncBaseTransport | None = None,
        *,
        conv_of: ConvOf = default_conv,
    ) -> None:
        self.runtime = runtime
        self.inner = inner or httpx.AsyncHTTPTransport()
        self.conv_of = conv_of
        self._peers: dict[str, PeerInfo] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or request.url.path in (ACK_PATH, WELL_KNOWN_PATH):
            return await self.inner.handle_async_request(request)

        peer = await self._discover(request.url)
        sidecar = self.runtime.sidecar
        body = await request.aread()
        conv = self.conv_of(body)

        env = await sidecar.send(
            peer.agent_id, conv, body,
            ack_first=_ack_first.get(), reply_to=self.runtime.reply_to,
        )
        request.headers[ENVELOPE_HEADER] = env.encode()

        try:
            response = await self.inner.handle_async_request(request)
            content = await response.aread()
            await response.aclose()
        except Exception:
            sidecar.fail(peer.agent_id, conv, env.seq, "transport_error")
            raise

        raw = response.headers.get(ENVELOPE_HEADER)
        if raw is None:
            sidecar.fail(peer.agent_id, conv, env.seq, "missing_receipt")
            raise LedgerTransportError(
                f"{peer.agent_id} replied {response.status_code} without a ledger receipt",
                request=request,
            )
        try:
            reply = Envelope.decode(raw)
            if reply.sender != peer.agent_id:
                raise LedgerRejected(f"reply signed by {reply.sender!r}, expected {peer.agent_id!r}")
            await sidecar.receive(reply, content)
        except Exception as e:
            sidecar.fail(peer.agent_id, conv, env.seq, "bad_receipt")
            raise LedgerTransportError(f"invalid ledger receipt: {e}", request=request) from e

        headers = [
            (k, v) for k, v in response.headers.raw
            if k.lower() not in (b"content-encoding", b"content-length", b"transfer-encoding")
        ]
        return httpx.Response(response.status_code, headers=headers, content=content, request=request)

    async def _discover(self, url: httpx.URL) -> PeerInfo:
        origin = f"{url.scheme}://{url.netloc.decode('ascii')}"
        if origin in self._peers:
            return self._peers[origin]
        req = httpx.Request("GET", origin + WELL_KNOWN_PATH)
        resp = await self.inner.handle_async_request(req)
        data = await resp.aread()
        await resp.aclose()
        if resp.status_code != 200:
            raise LedgerTransportError(
                f"{origin} does not run an a2a-ledger sidecar ({resp.status_code})", request=req
            )
        info = json.loads(data)
        peer = PeerInfo(info["agent_id"], info["public_key"], origin + info.get("ack_path", ACK_PATH))
        sidecar = self.runtime.sidecar
        known = sidecar.peer_keys.setdefault(peer.agent_id, peer.public_key)
        if known != peer.public_key:
            raise LedgerTransportError(f"key for {peer.agent_id!r} changed", request=req)
        self.runtime.ack_urls[peer.agent_id] = peer.ack_url
        self._peers[origin] = peer
        return peer


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"
