"""Test resends, receipt timers, gap reports, timeouts and abandoned messages."""

from dataclasses import replace

import pytest
from support.pair import CONV, deliver, make_pair

from a2a_trust.ledger.records import ZERO, Ack, EntryKind
from a2a_trust.ledger.session import EnvelopeRejectedError, RejectCode


def test_resend_after_the_interval_with_the_same_bytes() -> None:
    """An unacked message is due for resend every RESEND_INTERVAL, unchanged."""
    a, b, clock = make_pair()
    env = a.session.send(b.agent.name, CONV, b"x")

    clock.advance(4_999)
    assert a.session.tick().resend == ()
    clock.advance(1)
    due = a.session.tick()
    clock.advance(1)

    assert [(peer, out.envelope, out.payload) for peer, out in due.resend] == [
        (b.agent.name, env, b"x")
    ]
    assert a.session.tick().resend == ()
    assert a.kinds() == [EntryKind.SEND]


def test_settled_message_is_not_resent() -> None:
    """Once receipted, a message is never due again."""
    a, b, clock = make_pair()
    deliver(a, b)
    a.session.receive(b.session.ack_only(a.agent.name), b"", b.agent.identity)

    clock.advance(10_000)

    assert a.session.tick().resend == ()


def test_owed_receipt_is_due_after_ack_delay() -> None:
    """A receiver owes an ack-only once ACK_DELAY passes with no envelope to that peer."""
    a, b, clock = make_pair()
    deliver(a, b)

    clock.advance(499)
    assert b.session.tick().ack_only == ()
    clock.advance(1)
    assert b.session.tick().ack_only == (a.agent.name,)
    b.session.send(a.agent.name, CONV, b"reply")
    assert b.session.tick().ack_only == ()


def test_overdue_gap_makes_an_ack_only_due_until_reported() -> None:
    """An unreported gap past REORDER_WINDOW makes an ack-only due; reporting it stops that."""
    a, b, clock = make_pair()
    a.session.send(b.agent.name, CONV, b"1")
    m2 = a.session.send(b.agent.name, CONV, b"2")
    b.session.receive(m2, b"2", a.agent.identity)
    b.session.ack_only(a.agent.name)

    clock.advance(1_000)
    assert b.session.tick().ack_only == (a.agent.name,)
    b.session.ack_only(a.agent.name)
    assert b.session.tick().ack_only == ()
    assert b.kinds().count(EntryKind.MISSING) == 1


def test_deadline_logs_timeout_and_abandons() -> None:
    """At ACK_DEADLINE the sender logs TIMEOUT, reports it, and lists the seq as abandoned."""
    a, b, clock = make_pair()
    env = a.session.send(b.agent.name, CONV, b"x")

    clock.advance(120_000)
    due = a.session.tick()
    notice = a.session.ack_only(b.agent.name)

    assert [(t.peer, t.seq, t.obj_hash) for t in due.timed_out] == [
        (b.agent.name, 1, env.obj_hash())
    ]
    assert due.ack_only == (b.agent.name,)
    assert a.kinds() == [EntryKind.SEND, EntryKind.TIMEOUT, EntryKind.ACK]
    assert a.entries()[1].detail == "deadline"
    assert notice.abandoned == (1,)
    assert a.session.tick().timed_out == ()


def test_receiver_closes_an_abandoned_gap_and_moves_on() -> None:
    """m2 abandoned: B logs CLOSED, its upto passes 2, and the late m2 is refused."""
    a, b, clock = make_pair()
    m1 = a.session.send(b.agent.name, CONV, b"1")
    m2 = a.session.send(b.agent.name, CONV, b"2")
    m3 = a.session.send(b.agent.name, CONV, b"3")
    b.session.receive(m1, b"1", a.agent.identity)
    b.session.receive(m3, b"3", a.agent.identity)
    a.session.receive(b.session.ack_only(a.agent.name), b"", b.agent.identity)

    clock.advance(120_000)
    a.session.tick()
    b.session.receive(a.session.ack_only(b.agent.name), b"", a.agent.identity)
    receipt = b.session.ack_only(a.agent.name)

    assert EntryKind.CLOSED in b.kinds()
    assert receipt.ack == Ack(3, m3.obj_hash())
    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(m2, b"2", a.agent.identity)
    assert caught.value.code is RejectCode.ABANDONED


def test_ack_passing_an_abandoned_seq_as_zero_is_accepted() -> None:
    """When upto lands on a closed seq, upto_hash is zero; the sender accepts that, no ANOMALY."""
    a, b, clock = make_pair()
    a.session.send(b.agent.name, CONV, b"1")

    clock.advance(120_000)
    a.session.tick()
    b.session.receive(a.session.ack_only(b.agent.name), b"", a.agent.identity)
    receipt = b.session.ack_only(a.agent.name)
    a.session.receive(receipt, b"", b.agent.identity)

    assert receipt.ack == Ack(1, ZERO)
    assert EntryKind.ANOMALY not in a.kinds()
    assert a.session.ack_only(b.agent.name).abandoned == ()


def test_zero_hash_for_a_seq_never_abandoned_is_an_anomaly() -> None:
    """A peer cannot claim a gap closed that the sender never abandoned."""
    a, b, _ = make_pair()
    deliver(a, b)
    honest = b.session.ack_only(a.agent.name)
    lying = replace(honest, ack=Ack(1, ZERO), sig=b"").signed(b.agent.signer)

    result = a.session.receive(lying, b"", b.agent.identity)

    assert result.settled == ()
    assert a.entries()[-1].detail == "unknown_ack"


def test_abandon_of_a_received_message_is_ignored() -> None:
    """If B already has the message, the sender's give-up closes nothing."""
    a, b, clock = make_pair()
    deliver(a, b)

    clock.advance(120_000)
    a.session.tick()
    b.session.receive(a.session.ack_only(b.agent.name), b"", a.agent.identity)

    assert EntryKind.CLOSED not in b.kinds()
    assert b.session.ack_only(a.agent.name).ack.upto_hash != ZERO


def test_missing_report_resends_at_once_and_resets_the_timer() -> None:
    """A missing report returns the message for immediate resend and restarts its interval."""
    a, b, clock = make_pair()
    a.session.send(b.agent.name, CONV, b"1")
    m2 = a.session.send(b.agent.name, CONV, b"2")
    b.session.receive(m2, b"2", a.agent.identity)

    clock.advance(4_000)
    b.session.ack_only(a.agent.name)
    report = b.session.ack_only(a.agent.name)
    result = a.session.receive(report, b"", b.agent.identity)
    clock.advance(1_000)

    assert [o.envelope.seq for o in result.resend] == [1]
    assert [o.envelope.seq for _, o in a.session.tick().resend] == []
