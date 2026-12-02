"""Two sessions, A and B, each with its own ledger, sharing one fake clock."""

from __future__ import annotations

from dataclasses import dataclass

from a2a_trust.ledger.log import Ledger
from a2a_trust.ledger.records import Entry, EntryKind, sha256
from a2a_trust.ledger.session import Received, Session
from a2a_trust.ledger.settings import LedgerSettings
from a2a_trust.ledger.store import MemoryLogStore

from .agents import A, B, TestAgent
from .clock import FakeClock

CONV = sha256(b"context-1")
SETTINGS = LedgerSettings(
    n_seal=64,
    t_seal_ms=5_000,
    ack_delay_ms=500,
    reorder_window_ms=1_000,
    resend_interval_ms=5_000,
    ack_deadline_ms=120_000,
)


@dataclass
class Side:
    """One agent's session, ledger and store."""

    agent: TestAgent
    store: MemoryLogStore
    ledger: Ledger
    session: Session

    def entries(self) -> list[Entry]:
        """Return the entries in this side's log, in order."""
        return [
            Entry.from_json({k: v for k, v in r.items() if k != "t"})
            for r in self.store.read()
            if r["t"] == "entry"
        ]

    def kinds(self) -> list[EntryKind]:
        """Return the kinds of this side's log entries, in order."""
        return [e.kind for e in self.entries()]


def make_side(agent: TestAgent, clock: FakeClock, settings: LedgerSettings = SETTINGS) -> Side:
    """Create a fresh side for ``agent``."""
    store = MemoryLogStore()
    ledger = Ledger(store, agent.signer, agent.fingerprint, settings, clock)
    return Side(agent, store, ledger, Session(agent.name, ledger, settings, clock))


def make_pair(settings: LedgerSettings = SETTINGS) -> tuple[Side, Side, FakeClock]:
    """Create sides for A and B with one shared clock."""
    clock = FakeClock()
    return make_side(A, clock, settings), make_side(B, clock, settings), clock


def deliver(frm: Side, to: Side, payload: bytes = b"hello") -> Received:
    """Send a message from ``frm`` to ``to`` and have ``to`` receive it."""
    env = frm.session.send(to.agent.name, CONV, payload)
    return to.session.receive(env, payload, frm.agent.identity)
