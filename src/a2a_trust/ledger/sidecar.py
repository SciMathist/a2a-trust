"""4 The sidecar: send, receive, acks.

The receipt for a message you received is the ack field of the next real
message you send, and it covers every earlier message in that conversation.
If no real message goes out within ACK_DELAY, a standalone ack-only message
is sent. An ack-only message is never acked by another ack-only message, so
two agents cannot ping-pong forever.

Acks are a contiguous watermark: "I hold every message you sent me in this
conversation up to seq N". Messages that arrive out of order (concurrent HTTP
requests) are held above the watermark until the gap fills, so a peer is
never told a message arrived when it has not.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from .ledger import Ledger
from .records import Ack, Envelope, EnvelopeKind
from .settings import sha256_hex

log = logging.getLogger(__name__)

ConvKey = tuple[str, str]  # (peer, conv)
DeliverAck = Callable[[str, Envelope], Awaitable[None]]
TimeoutPolicy = Callable[[str, str, int, str], "Awaitable[None] | None"]


class LedgerRejected(Exception):
    """An incoming envelope failed validation. Nothing was logged and the
    payload must not reach the agent.
    """

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class ConvState:
    out_seq: int = 0
    sent: dict[int, str] = field(default_factory=dict)  # seq -> env hash
    outstanding: set[int] = field(default_factory=set)  # msg seqs awaiting ack
    peer_acked: int = 0  # highest of our seqs the peer has acked

    watermark: int = 0  # every peer seq <= this has been received
    watermark_hash: str | None = None
    above: dict[int, str] = field(default_factory=dict)  # received, above a gap
    max_msg_in: int = 0  # highest peer seq that was a real message
    acked_out: int = 0  # highest watermark we have put in an ack

    @property
    def pending(self) -> bool:
        """A real message from the peer is not yet covered by any ack we sent."""
        return self.max_msg_in > self.acked_out

    def current_ack(self) -> Ack | None:
        if self.watermark == 0 or self.watermark_hash is None:
            return None
        return Ack(self.watermark, self.watermark_hash)

    def is_duplicate(self, seq: int) -> bool:
        return seq <= self.watermark or seq in self.above

    def check_ack(self, ack: Ack) -> str | None:
        if ack.seq > self.out_seq:
            return f"ack for seq {ack.seq} but only {self.out_seq} were sent"
        expected = self.sent.get(ack.seq)
        if expected is not None and expected != ack.env_hash:
            return f"ack for seq {ack.seq} names an envelope that was never sent"
        if expected is None and ack.seq > self.peer_acked:
            return f"ack for seq {ack.seq} cannot be matched"
        return None

    def on_sent(self, env: Envelope, env_hash: str) -> None:
        self.out_seq = env.seq
        self.sent[env.seq] = env_hash
        if env.kind == "msg":
            self.outstanding.add(env.seq)
        if env.ack:
            self.acked_out = max(self.acked_out, env.ack.seq)

    def on_received(self, env: Envelope, env_hash: str) -> list[int]:
        """Record a peer envelope; return our msg seqs it newly acknowledges."""
        self.above[env.seq] = env_hash
        while self.watermark + 1 in self.above:
            self.watermark += 1
            self.watermark_hash = self.above.pop(self.watermark)
        if env.kind == "msg":
            self.max_msg_in = max(self.max_msg_in, env.seq)

        newly: list[int] = []
        if env.ack and env.ack.seq > self.peer_acked:
            self.peer_acked = env.ack.seq
            newly = sorted(s for s in self.outstanding if s <= env.ack.seq)
            self.outstanding.difference_update(newly)
            # Keep the hash at peer_acked so a repeated ack still verifies.
            self.sent = {s: h for s, h in self.sent.items() if s >= self.peer_acked}
        return newly


class Sidecar:
    def __init__(
        self,
        agent_id: str,
        ledger: Ledger,
        *,
        deliver_ack: DeliverAck | None = None,
        on_timeout: TimeoutPolicy | None = None,
    ) -> None:
        self.agent_id = agent_id
        self.ledger = ledger
        self.signer = ledger.signer
        self.settings = ledger.settings
        self.deliver_ack = deliver_ack
        self.on_timeout = on_timeout

        self.peer_keys: dict[str, str] = {}
        self.reply_to: dict[str, str] = {}
        self._convs: dict[ConvKey, ConvState] = {}
        self._ack_timers: dict[ConvKey, asyncio.TimerHandle] = {}
        self._deadlines: dict[tuple[str, str, int], asyncio.TimerHandle] = {}
        self._tasks: set[asyncio.Task] = set()
        self._sealer: asyncio.Task | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

        self._restore()

    # -- public API --------------------------------------------------------

    def state(self, peer: str, conv: str) -> ConvState:
        return self._convs.setdefault((peer, conv), ConvState())

    async def send(
        self,
        peer: str,
        conv: str,
        payload: bytes,
        *,
        kind: EnvelopeKind = "msg",
        ack_first: bool = False,
        reply_to: str | None = None,
    ) -> Envelope:
        """Log a SEND and return the signed envelope to put on the wire.

        The entry is on disk before this returns, so before the message leaves.
        """
        self._ensure_started()
        st = self.state(peer, conv)

        def make(pin):
            return Envelope(
                sender=self.agent_id,
                sender_key=self.signer.public_hex,
                receiver=peer,
                conv=conv,
                seq=st.out_seq + 1,
                kind=kind,
                payload_hash=sha256_hex(payload),
                pin=pin,
                ack=st.current_ack(),
                ts=self.ledger.clock(),
                ack_first=ack_first,
                reply_to=reply_to,
            ).signed(self.signer)

        entry = self.ledger.append("SEND", peer, conv, make_envelope=make)
        env = entry.get_envelope()
        assert env is not None
        st.on_sent(env, entry.env_hash or env.hash())

        if st.pending:
            self._arm_ack_timer(peer, conv)  # watermark still has a gap
        else:
            self._cancel_ack_timer(peer, conv)
        if kind == "msg":
            self._arm_deadline(peer, conv, env.seq)
        return env

    async def receive(
        self, env: Envelope, payload: bytes, *, reply_expected: bool = False
    ) -> Envelope:
        """Validate and log a RECV. Only after this returns may the payload
        reach the agent.

        reply_expected: a reply is certain to follow (the HTTP response to this
        request), so it will carry the ack and no ack-only timer is started.
        """
        self._ensure_started()
        self._validate(env, payload)
        st = self.state(env.sender, env.conv)

        entry = self.ledger.append("RECV", env.sender, env.conv, envelope=env)
        self.peer_keys.setdefault(env.sender, env.sender_key)
        if env.reply_to:
            self.reply_to[env.sender] = env.reply_to

        for seq in st.on_received(env, entry.env_hash or env.hash()):
            self._cancel_deadline(env.sender, env.conv, seq)

        if st.pending and not reply_expected and not env.ack_first:
            self._arm_ack_timer(env.sender, env.conv)
        return env

    async def ack_now(self, peer: str, conv: str) -> Envelope:
        """Send an ack-only message immediately (ack-before-acting, or timer)."""
        if self.deliver_ack is None:
            raise RuntimeError("no deliver_ack transport configured")
        env = await self.send(peer, conv, b"", kind="ack")
        await self.deliver_ack(peer, env)
        return env

    def fail(self, peer: str, conv: str, seq: int, reason: str) -> None:
        """The transport says no receipt can come (e.g. connection error)."""
        self._cancel_deadline(peer, conv, seq)
        self._timeout(peer, conv, seq, reason)

    def start(self) -> None:
        self._ensure_started()

    async def stop(self, *, seal: bool = True) -> None:
        for h in [*self._ack_timers.values(), *self._deadlines.values()]:
            h.cancel()
        self._ack_timers.clear()
        self._deadlines.clear()
        if self._sealer:
            self._sealer.cancel()
            self._sealer = None
        for t in list(self._tasks):
            t.cancel()
        self._loop = None
        if seal:
            self.ledger.seal()

    # -- validation ------------------------------------------------------

    def _validate(self, env: Envelope, payload: bytes) -> None:
        if env.receiver != self.agent_id:
            raise LedgerRejected(f"envelope is addressed to {env.receiver!r}")
        if env.sender == self.agent_id:
            raise LedgerRejected("envelope claims to come from this agent")
        if not env.signature_valid():
            raise LedgerRejected("bad envelope signature", 401)
        known = self.peer_keys.get(env.sender)
        if known is not None and known != env.sender_key:
            raise LedgerRejected(f"key for {env.sender!r} changed", 401)
        if sha256_hex(payload) != env.payload_hash:
            raise LedgerRejected("payload does not match its hash")
        if env.kind == "ack" and payload:
            raise LedgerRejected("ack-only message carries a payload")
        st = self.state(env.sender, env.conv)
        if st.is_duplicate(env.seq):
            raise LedgerRejected(f"seq {env.seq} already received", 409)
        if env.ack:
            problem = st.check_ack(env.ack)
            if problem:
                raise LedgerRejected(problem, 409)

    # -- timers ----------------------------------------------------------

    def _ensure_started(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is loop:
            return
        # First use, or a new event loop (e.g. a fresh test client).
        self._loop = loop
        self._ack_timers.clear()
        self._deadlines.clear()
        self._sealer = loop.create_task(self._seal_loop())
        for (peer, conv), st in self._convs.items():
            for seq in st.outstanding:
                self._arm_deadline(peer, conv, seq)
            if st.pending:
                self._arm_ack_timer(peer, conv)

    async def _seal_loop(self) -> None:
        interval = max(0.05, min(1.0, self.settings.t_seal / 4))
        while True:
            await asyncio.sleep(interval)
            try:
                self.ledger.seal_if_due()
            except Exception:  # pragma: no cover - disk errors
                log.exception("ledger seal failed")

    def _spawn(self, coro: Awaitable[None]) -> None:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _arm_ack_timer(self, peer: str, conv: str) -> None:
        key = (peer, conv)
        if key in self._ack_timers or self._loop is None:
            return

        def fire() -> None:
            self._ack_timers.pop(key, None)
            if self.state(peer, conv).pending:
                self._spawn(self._send_ack_only(peer, conv))

        self._ack_timers[key] = self._loop.call_later(self.settings.ack_delay, fire)

    def _cancel_ack_timer(self, peer: str, conv: str) -> None:
        h = self._ack_timers.pop((peer, conv), None)
        if h:
            h.cancel()

    async def _send_ack_only(self, peer: str, conv: str) -> None:
        try:
            await self.ack_now(peer, conv)
        except Exception:
            log.warning("ack-only to %s/%s was not delivered", peer, conv, exc_info=True)

    def _arm_deadline(self, peer: str, conv: str, seq: int) -> None:
        key = (peer, conv, seq)
        if key in self._deadlines or self._loop is None:
            return

        def fire() -> None:
            self._deadlines.pop(key, None)
            self._timeout(peer, conv, seq, "no_ack")

        self._deadlines[key] = self._loop.call_later(self.settings.ack_deadline, fire)

    def _cancel_deadline(self, peer: str, conv: str, seq: int) -> None:
        h = self._deadlines.pop((peer, conv, seq), None)
        if h:
            h.cancel()

    def _timeout(self, peer: str, conv: str, seq: int, reason: str) -> None:
        st = self.state(peer, conv)
        if seq not in st.outstanding:
            return
        st.outstanding.discard(seq)
        self.ledger.append(
            "TIMEOUT", peer, conv, detail={"seq": seq, "reason": reason}
        )
        if self.on_timeout is not None:
            result = self.on_timeout(peer, conv, seq, reason)
            if inspect.isawaitable(result):
                self._spawn(result)

    # -- restart -----------------------------------------------------------

    def _restore(self) -> None:
        """Rebuild conversation state from the log after a restart."""
        for e in self.ledger.entries():
            st = self.state(e.peer, e.conv)
            env = e.get_envelope()
            if e.kind == "SEND" and env:
                st.on_sent(env, e.env_hash or env.hash())
            elif e.kind == "RECV" and env:
                self.peer_keys.setdefault(env.sender, env.sender_key)
                if env.reply_to:
                    self.reply_to[env.sender] = env.reply_to
                st.on_received(env, e.env_hash or env.hash())
            elif e.kind == "TIMEOUT" and e.detail:
                st.outstanding.discard(int(e.detail["seq"]))
