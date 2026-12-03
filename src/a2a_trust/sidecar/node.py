"""Run the trust protocol for one agent over HTTP: inbound, outbound, receipts and timers.

The node is the sidecar's logic; ``public`` and ``local`` adapt it to HTTP routes.
Every method runs on one event loop, because ``Session`` is not thread-safe.
Payloads are never logged. A refused request raises ``Refused`` with a safe reason.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import re
from collections.abc import Coroutine, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from a2a_trust.extension import (
    EXTENSION_URI,
    EXTENSIONS_HEADER,
    TrustParams,
    declare,
    is_activated,
)
from a2a_trust.identity.fingerprint import CertFingerprint
from a2a_trust.identity.names import ANSName
from a2a_trust.ledger.codec import HEADER_NAME
from a2a_trust.ledger.log import Ledger
from a2a_trust.ledger.records import AckPolicy, Envelope, EnvelopeKind, RecordError, sha256
from a2a_trust.ledger.session import (
    EnvelopeRejectedError,
    Outgoing,
    Received,
    Session,
    WindowFullError,
)

from .peers import CARD_PATH, Peer, PeerDirectory, PeerRejectedError

MAX_BODY_BYTES = 1024 * 1024
ACK_POLICY_HEADER = "A2A-Trust-Ack-Policy"
"""Local-only request header; the value ``immediate`` asks the peer to receipt before acting."""
STREAMING_METHODS = frozenset(
    {"SendStreamingMessage", "SubscribeToTask", "message/stream", "tasks/resubscribe"}
)
JSON = "application/json"
VERSION_HEADER = "A2A-Version"
"""The A2A protocol version header; A2A 1.x servers read a request without it as 0.3."""
_VERSION_RE = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}", re.ASCII)

log = logging.getLogger(__name__)


RECEIPT_UNDELIVERED = "receipt_undelivered"
"""Refusal code: an ``immediate`` receipt could not be delivered, so the receiver did not act.

The request stays failed: a resend of the same message is receipted but never acted on.
The sender's agent decides whether to send a new request.
"""
REFUSED = "refused"


class Refused(Exception):
    """A request the sidecar will not serve. ``reason`` and ``code`` contain no payload data."""

    def __init__(self, status: int, reason: str, code: str = REFUSED) -> None:
        """Keep the HTTP status, the reason and a stable code."""
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.code = code


@dataclass(frozen=True)
class Reply:
    """An HTTP answer the sidecar gives."""

    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Identity:
    """This agent's own published values."""

    me: ANSName
    params: TrustParams
    chain_pem: bytes
    public_url: str
    local_base_url: str
    """``http://127.0.0.1:<local_port>``; the agent reaches peers below it."""


def conversation(body: bytes) -> bytes | None:
    """Return the hashed ``contextId`` of a JSON-RPC request, or None if it has none.

    Raises:
        Refused: If the body is not a JSON-RPC object or asks for streaming.
    """
    try:
        request = json.loads(body)
    except ValueError:
        raise Refused(400, "body is not JSON") from None
    if not isinstance(request, dict):
        raise Refused(400, "body is not a JSON-RPC request")
    if request.get("method") in STREAMING_METHODS:
        raise Refused(400, "streaming is not supported")
    params = request.get("params")
    message = params.get("message") if isinstance(params, dict) else None
    context = message.get("contextId") if isinstance(message, dict) else None
    return sha256(context.encode()) if isinstance(context, str) else None


def decode_envelope(header: str | None, kind: EnvelopeKind) -> Envelope:
    """Parse the untrusted envelope header and require ``kind``.

    Raises:
        Refused: If the header is missing, malformed or of another kind.
    """
    if header is None:
        raise Refused(400, "missing envelope")
    try:
        env = Envelope.decode(header)
    except RecordError:
        raise Refused(400, "malformed envelope") from None
    if env.kind is not kind:
        raise Refused(400, "wrong envelope kind")
    return env


class Node:
    """The sidecar of one agent."""

    def __init__(
        self,
        identity: Identity,
        session: Session,
        ledger: Ledger,
        directory: PeerDirectory,
        http: httpx.AsyncClient,
        agent_url: str,
    ) -> None:
        """Serve ``identity`` for the agent at ``agent_url``; ``http`` reaches peers and agent."""
        self._id = identity
        self._session = session
        self._ledger = ledger
        self._directory = directory
        self._http = http
        self._agent_url = agent_url
        self._tasks: set[asyncio.Task[None]] = set()

    # ---------- public side ----------

    async def card(self) -> dict[str, Any]:
        """Return the agent's card, declaring the extension and pointing at the sidecar.

        Raises:
            Refused: If the agent's card cannot be read.
        """
        try:
            response = await self._http.get(self._agent_url + CARD_PATH)
            card = response.json()
        except (httpx.HTTPError, ValueError):
            raise Refused(502, "agent card unavailable") from None
        if response.status_code != 200 or not isinstance(card, dict):
            raise Refused(502, "agent card unavailable")
        return declare(card, self._id.params, self._id.public_url)

    def certificate(self) -> bytes:
        """Return this agent's identity certificate chain as PEM."""
        return self._id.chain_pem

    async def inbound(
        self,
        header: str | None,
        extensions: Iterable[str],
        body: bytes,
        version: str | None = None,
    ) -> Reply:
        """Check, log and forward a peer's request to the agent, and sign the agent's reply.

        ``version`` is the request's ``A2A-Version`` header; a well-formed value is
        passed on to the agent.

        Raises:
            Refused: If any check fails; the payload then never reaches the agent.
        """
        if not is_activated(extensions):
            raise Refused(400, "a2a-trust extension not activated")
        env = decode_envelope(header, EnvelopeKind.MSG)
        conv = conversation(body)
        if env.conv != conv:
            raise Refused(400, "envelope names another conversation")
        peer = await self._peer(env.sender, env.sender_cert)
        received = self._receive(env, body, peer)
        if received.ack_now and not await self._send_ack(peer):
            raise Refused(503, "receipt could not be delivered", RECEIPT_UNDELIVERED)
        if not received.deliver:
            raise Refused(409, "duplicate message")
        answer = await self._call_agent(body, a2a_version(version))
        try:
            reply = self._session.send(env.sender, conv, answer.content)
        except WindowFullError:
            raise Refused(503, "too many unreceipted messages to this peer") from None
        return Reply(answer.status_code, answer.content, self._headers(reply))

    async def ledger_receipt(self, header: str | None, body: bytes) -> None:
        """Log an ack-only envelope a peer sent to the ledger endpoint.

        Raises:
            Refused: If it fails a check.
        """
        if body:
            raise Refused(400, "ack-only carries no body")
        env = decode_envelope(header, EnvelopeKind.ACK_ONLY)
        peer = await self._peer(env.sender, env.sender_cert)
        self._receive(env, b"", peer)

    # ---------- local side ----------

    async def peer_card(self, host: str) -> dict[str, Any]:
        """Return a verified peer's card as the agent should see it: reached through the sidecar.

        Raises:
            Refused: If the peer is unknown or fails verification.
        """
        peer = await self._verified(host)
        card = copy.deepcopy(dict(peer.card))
        capabilities = card.get("capabilities")
        if isinstance(capabilities, dict):
            capabilities["extensions"] = [
                e
                for e in capabilities.get("extensions") or []
                if not (isinstance(e, dict) and e.get("uri") == EXTENSION_URI)
            ]
            capabilities["streaming"] = False
        url = f"{self._id.local_base_url}/peers/{host}"
        interfaces = card.get("supportedInterfaces")
        card["supportedInterfaces"] = [
            {**i, "url": url} for i in interfaces or [] if isinstance(i, dict)
        ]
        if "url" in card:
            card["url"] = url
        return card

    async def outbound(
        self, host: str, body: bytes, immediate: bool, version: str | None = None
    ) -> Reply:
        """Log and send the agent's request to a peer, and check and log the peer's reply.

        ``version`` is the agent's ``A2A-Version`` header. If it is missing or
        malformed, the peer card's protocol version is sent instead.

        Raises:
            Refused: If the peer fails verification, cannot be reached, or its reply fails a check.
        """
        conv = conversation(body)
        peer = await self._verified(host)
        policy = AckPolicy.IMMEDIATE if immediate else AckPolicy.PIGGYBACK
        try:
            env = self._session.send(peer.identity.ans_name, conv, body, policy)
        except WindowFullError:
            raise Refused(503, "too many unreceipted messages to this peer") from None
        version = a2a_version(version) or card_version(peer.card)
        response = await self._post(peer.base_url, env, body, version)
        if response is None:
            raise Refused(504, "peer unreachable; the message will be resent")
        received = await self._accept_reply(peer, response)
        if not received.deliver:
            raise Refused(502, "peer sent a duplicate reply")
        return Reply(response.status_code, response.content, {"content-type": JSON})

    # ---------- timers ----------

    async def tick(self) -> None:
        """Do what the session found due: resends, ack-onlys, timeouts; then seal if due."""
        due = self._session.tick()
        for name, out in due.resend:
            self._spawn(self._resend(name, out))
        for name in due.ack_only:
            self._spawn(self._ack_peer(name))
        for gone in due.timed_out:
            log.warning("message %d to %s was never receipted; abandoned", gone.seq, gone.peer)
        self._ledger.seal_if_due()

    async def restart(self) -> None:
        """Give up on messages unacked before a restart and tell the peers."""
        due = self._session.restart()
        for name in due.ack_only:
            self._spawn(self._ack_peer(name))

    async def drain(self) -> None:
        """Wait for background sends to finish."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    # ---------- helpers ----------

    async def _verified(self, host: str) -> Peer:
        """Return the verified configured peer ``host``, or refuse."""
        if not self._directory.knows(host):
            raise Refused(403, "unknown peer")
        try:
            return await self._directory.get(host)
        except PeerRejectedError as exc:
            raise Refused(502, f"peer failed verification: {exc.reason}") from None

    async def _peer(self, sender: ANSName, cert: CertFingerprint) -> Peer:
        """Return the verified peer that sent an envelope, or refuse before anything is logged."""
        host = sender.agent_host
        if not self._directory.knows(host):
            raise Refused(403, "unknown peer")
        try:
            return await self._directory.get(host, cert)
        except PeerRejectedError as exc:
            raise Refused(403, f"peer failed verification: {exc.reason}") from None

    def _receive(self, env: Envelope, payload: bytes, peer: Peer) -> Received:
        """Log a received envelope and start any resends the peer asked for."""
        try:
            received = self._session.receive(env, payload, peer.identity)
        except EnvelopeRejectedError as exc:
            raise Refused(409, f"envelope rejected: {exc.code.value}") from None
        for out in received.resend:
            self._spawn(self._resend(peer.identity.ans_name, out))
        return received

    async def _accept_reply(self, peer: Peer, response: httpx.Response) -> Received:
        """Check and log a peer's reply envelope; send a receipt if it asks for one."""
        if len(response.content) > MAX_BODY_BYTES:
            raise Refused(502, "peer reply too large")
        header = response.headers.get(HEADER_NAME)
        if header is None:
            raise _peer_refusal(response)
        env = decode_envelope(header, EnvelopeKind.MSG)
        if env.sender != peer.identity.ans_name:
            raise Refused(502, "reply from another agent")
        checked = await self._peer(env.sender, env.sender_cert)
        try:
            received = self._receive(env, response.content, checked)
        except Refused as exc:
            raise Refused(502, exc.reason) from None
        if received.ack_now:
            await self._send_ack(checked)
        return received

    async def _call_agent(self, body: bytes, version: str | None) -> httpx.Response:
        """Give a checked payload to the agent and return its answer."""
        headers = {"content-type": JSON, **_version_header(version)}
        try:
            return await self._http.post(self._agent_url, content=body, headers=headers)
        except httpx.HTTPError:
            raise Refused(502, "agent unreachable") from None

    async def _post(
        self, url: str, env: Envelope, body: bytes, version: str | None = None
    ) -> httpx.Response | None:
        """POST a signed request to a peer; return None if it cannot be reached."""
        headers = {**self._headers(env), **_version_header(version)}
        try:
            return await self._http.post(url, content=body, headers=headers)
        except httpx.HTTPError:
            log.info("peer %s unreachable", env.receiver)
            return None

    def _headers(self, env: Envelope) -> dict[str, str]:
        """Return the headers that carry ``env``."""
        return {"content-type": JSON, HEADER_NAME: env.encode(), EXTENSIONS_HEADER: EXTENSION_URI}

    async def _send_ack(self, peer: Peer) -> bool:
        """Log an ack-only to ``peer`` and POST it to its ledger endpoint; return success."""
        env = self._session.ack_only(peer.identity.ans_name)
        response = await self._post(peer.params.ledger_url, env, b"")
        return response is not None and response.status_code == 204

    async def _ack_peer(self, name: ANSName) -> None:
        """Send an ack-only that the timers asked for."""
        try:
            await self._send_ack(await self._verified(name.agent_host))
        except Refused as exc:
            log.info("ack-only to %s not sent: %s", name, exc.reason)

    async def _resend(self, name: ANSName, out: Outgoing) -> None:
        """Transmit a message again; log a late reply but do not deliver it."""
        try:
            peer = await self._verified(name.agent_host)
            version = card_version(peer.card)
            response = await self._post(peer.base_url, out.envelope, out.payload, version)
            if response is not None:
                await self._accept_reply(peer, response)
        except Refused as exc:
            log.info("resend %d to %s: %s", out.envelope.seq, name, exc.reason)

    def _spawn(self, work: Coroutine[Any, Any, None]) -> None:
        """Run ``work`` in the background and keep a reference until it ends."""
        task = asyncio.create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


def a2a_version(value: object) -> str | None:
    """Return ``value`` if it is a well-formed A2A version such as ``1.0``, else None.

    The header is not signed, so only this narrow form is passed on.
    """
    return value if isinstance(value, str) and _VERSION_RE.fullmatch(value) else None


def card_version(card: Mapping[str, Any]) -> str | None:
    """Return the protocol version of a card's first JSON-RPC interface, if well-formed."""
    for interface in card.get("supportedInterfaces") or []:
        if isinstance(interface, Mapping) and interface.get("protocolBinding") == "JSONRPC":
            return a2a_version(interface.get("protocolVersion"))
    return None


def _version_header(version: str | None) -> dict[str, str]:
    """Return the ``A2A-Version`` header for ``version``, or no header."""
    return {VERSION_HEADER: version} if version else {}


def _peer_refusal(response: httpx.Response) -> Refused:
    """Turn a peer's unsigned refusal into our own; only known codes pass, never peer text."""
    try:
        code = response.json().get("code")
    except (ValueError, AttributeError):
        code = None
    if response.status_code == 503 and code == RECEIPT_UNDELIVERED:
        return Refused(
            503, "receipt could not be delivered; the peer did not act", RECEIPT_UNDELIVERED
        )
    return Refused(502, f"peer refused the request ({response.status_code})")
