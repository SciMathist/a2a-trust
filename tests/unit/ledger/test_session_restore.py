"""Test rebuilding session state from the log, and giving up on unacked messages at restart."""

from pathlib import Path

import pytest
from support.agents import A, B
from support.clock import FakeClock
from support.pair import CONV, SETTINGS, Side, make_pair

from a2a_trust.ledger.log import Ledger
from a2a_trust.ledger.records import Ack, EntryKind
from a2a_trust.ledger.session import EnvelopeRejectedError, RejectCode, Session
from a2a_trust.ledger.store import FileLogStore


def _restored(side: Side, clock: FakeClock) -> Session:
    """Rebuild ``side``'s session from its own log, as after a restart."""
    ledger = Ledger(side.store, side.agent.signer, side.agent.fingerprint, SETTINGS, clock)
    side.ledger = ledger
    return Session.restore(side.agent.name, ledger, SETTINGS, clock)


def test_receiver_state_survives_a_restart() -> None:
    """A restored receiver acks the same upto, also and missing, and logs no MISSING twice."""
    a, b, clock = make_pair()
    m1 = a.session.send(B.name, CONV, b"1")
    a.session.send(B.name, CONV, b"2")
    m3 = a.session.send(B.name, CONV, b"3")
    b.session.receive(m1, b"1", A.identity)
    b.session.receive(m3, b"3", A.identity)
    clock.advance(1_000)
    live = b.session.ack_only(A.name)

    restored = _restored(b, clock)
    again = restored.ack_only(A.name)

    assert again.ack == live.ack == Ack(1, m1.obj_hash(), ((3, m3.obj_hash()),), (2,))
    assert b.kinds().count(EntryKind.MISSING) == 1


def test_restored_receiver_still_drops_duplicates() -> None:
    """A message logged before the restart is a duplicate after it."""
    a, b, clock = make_pair()
    env = a.session.send(B.name, CONV, b"x")
    b.session.receive(env, b"x", A.identity)

    result = _restored(b, clock).receive(env, b"x", A.identity)

    assert not result.deliver


def test_restored_receiver_still_refuses_an_abandoned_message() -> None:
    """A gap closed before the restart stays closed after it."""
    a, b, clock = make_pair()
    m1 = a.session.send(B.name, CONV, b"1")
    clock.advance(120_000)
    a.session.tick()
    b.session.receive(a.session.ack_only(B.name), b"", A.identity)

    with pytest.raises(EnvelopeRejectedError) as caught:
        _restored(b, clock).receive(m1, b"1", A.identity)

    assert caught.value.code is RejectCode.ABANDONED


def test_restart_gives_up_on_unacked_messages() -> None:
    """At restart the sender logs TIMEOUT (restart) for each unacked message and abandons it."""
    a, b, clock = make_pair()
    m1 = a.session.send(B.name, CONV, b"1")
    b.session.receive(m1, b"1", A.identity)
    a.session.receive(b.session.ack_only(A.name), b"", B.identity)
    m2 = a.session.send(B.name, CONV, b"2")

    restored = _restored(a, clock)
    due = restored.restart()
    notice = restored.ack_only(B.name)
    m3 = restored.send(B.name, CONV, b"3")

    assert [(t.seq, t.obj_hash) for t in due.timed_out] == [(2, m2.obj_hash())]
    assert due.ack_only == (B.name,)
    timeouts = [e for e in a.entries() if e.kind is EntryKind.TIMEOUT]
    assert [(e.seq, e.detail) for e in timeouts] == [(2, "restart")]
    assert notice.abandoned == (2,)
    assert (m3.seq, m3.prev) == (3, m2.obj_hash())
    assert restored.tick().resend == ()


def test_restart_with_nothing_unacked_does_nothing() -> None:
    """A clean restart logs nothing and notifies no one."""
    a, b, clock = make_pair()
    count = len(a.entries())

    due = _restored(a, clock).restart()

    assert (due.timed_out, due.ack_only) == ((), ())
    assert len(a.entries()) == count


def test_restore_from_a_file_log(tmp_path: Path) -> None:
    """A session over a real file log restores after the process is gone."""
    clock = FakeClock()
    path = tmp_path / "a.jsonl"
    ledger = Ledger(FileLogStore(path), A.signer, A.fingerprint, SETTINGS, clock)
    Session(A.name, ledger, SETTINGS, clock).send(B.name, CONV, b"x")

    reopened = Ledger(FileLogStore(path), A.signer, A.fingerprint, SETTINGS, clock)
    session = Session.restore(A.name, reopened, SETTINGS, clock)

    assert session.restart().timed_out[0].seq == 1
    assert session.send(B.name, CONV, b"y").seq == 2
