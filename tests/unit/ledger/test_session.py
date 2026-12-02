"""Test per-peer numbering, gap-free acks and receive checks."""

from dataclasses import replace

import pytest
from support.agents import C
from support.pair import CONV, deliver, make_pair

from a2a_trust.ledger.records import (
    MAX_WINDOW,
    ZERO,
    Ack,
    AckPolicy,
    EntryKind,
    EnvelopeKind,
    sha256,
)
from a2a_trust.ledger.session import EnvelopeRejectedError, RejectCode, WindowFullError


def test_first_message_is_seq_1_and_logged_before_it_leaves() -> None:
    """The first message to a peer is seq 1 with no prev, pinned to the state before its entry."""
    a, b, _ = make_pair()
    pin_before = a.ledger.pin()

    env = a.session.send(b.agent.name, CONV, b"hello")

    assert (env.seq, env.prev, env.pin) == (1, ZERO, pin_before)
    assert a.kinds() == [EntryKind.SEND]
    assert a.entries()[0].state_before == env.pin


def test_numbering_spans_conversations() -> None:
    """Messages to one peer share one numbering across contexts, linked by prev."""
    a, b, _ = make_pair()

    first = a.session.send(b.agent.name, sha256(b"ctx-1"), b"x")
    second = a.session.send(b.agent.name, sha256(b"ctx-2"), b"y")
    other_peer = a.session.send(C.name, CONV, b"z")

    assert (first.seq, second.seq, other_peer.seq) == (1, 2, 1)
    assert second.prev == first.obj_hash()


def test_reply_carries_a_gap_free_receipt() -> None:
    """B's reply acks m1 with upto 1, and A settles m1."""
    a, b, _ = make_pair()
    received = deliver(a, b)
    reply = b.session.send(a.agent.name, CONV, b"reply")

    settled = a.session.receive(reply, b"reply", b.agent.identity)

    assert received.deliver and not received.ack_now
    assert reply.ack == Ack(1, received.envelope.obj_hash())
    assert settled.settled == (1,)
    assert b.kinds() == [EntryKind.RECV, EntryKind.SEND]


def test_ack_never_claims_past_a_gap() -> None:
    """With m2 lost, B acks upto 1 and lists 3 separately; A settles 1 and 3 but not 2."""
    a, b, _ = make_pair()
    m1 = a.session.send(b.agent.name, CONV, b"1")
    a.session.send(b.agent.name, CONV, b"2")
    m3 = a.session.send(b.agent.name, CONV, b"3")
    b.session.receive(m1, b"1", a.agent.identity)
    b.session.receive(m3, b"3", a.agent.identity)

    reply = b.session.send(a.agent.name, CONV, b"r")
    result = a.session.receive(reply, b"r", b.agent.identity)

    assert reply.ack == Ack(1, m1.obj_hash(), ((3, m3.obj_hash()),), ())
    assert result.settled == (1, 3)


def test_gap_is_reported_after_the_window_and_logged_once() -> None:
    """After REORDER_WINDOW, B reports 2 missing, logs MISSING once, and A resends m2 at once."""
    a, b, clock = make_pair()
    m1 = a.session.send(b.agent.name, CONV, b"1")
    m2 = a.session.send(b.agent.name, CONV, b"2")
    m3 = a.session.send(b.agent.name, CONV, b"3")
    b.session.receive(m1, b"1", a.agent.identity)
    b.session.receive(m3, b"3", a.agent.identity)

    clock.advance(1_000)
    report = b.session.ack_only(a.agent.name)
    again = b.session.ack_only(a.agent.name)
    result = a.session.receive(report, b"", b.agent.identity)

    assert report.ack.missing == (2,) and again.ack.missing == (2,)
    assert b.kinds().count(EntryKind.MISSING) == 1
    assert [o.envelope for o in result.resend] == [m2]
    b.session.receive(m2, b"2", a.agent.identity)
    assert b.session.ack_only(a.agent.name).ack.upto == 3


def test_reordering_inside_the_window_is_not_reported() -> None:
    """m3 before m2, both inside REORDER_WINDOW: no MISSING entry."""
    a, b, clock = make_pair()
    m1 = a.session.send(b.agent.name, CONV, b"1")
    m2 = a.session.send(b.agent.name, CONV, b"2")
    b.session.receive(m2, b"2", a.agent.identity)
    clock.advance(999)
    b.session.receive(m1, b"1", a.agent.identity)

    assert b.session.ack_only(a.agent.name).ack == Ack(2, m2.obj_hash())
    assert EntryKind.MISSING not in b.kinds()


def test_duplicate_is_not_logged_or_delivered_again() -> None:
    """A resend of a logged message gets a fresh receipt, no entry and no delivery."""
    a, b, _ = make_pair()
    env = a.session.send(b.agent.name, CONV, b"hello")
    b.session.receive(env, b"hello", a.agent.identity)

    again = b.session.receive(env, b"hello", a.agent.identity)

    assert (again.deliver, again.ack_now) == (False, True)
    assert b.kinds() == [EntryKind.RECV]


def test_two_messages_with_one_seq_are_logged_as_evidence() -> None:
    """A second, different envelope for seq 1 is rejected and kept as EQUIVOCATION."""
    a, b, _ = make_pair()
    first = a.session.send(b.agent.name, CONV, b"hello")
    b.session.receive(first, b"hello", a.agent.identity)
    forged = replace(first, payload_hash=sha256(b"other"), sig=b"").signed(a.agent.signer)

    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(forged, b"other", a.agent.identity)

    assert caught.value.code is RejectCode.EQUIVOCATION
    assert b.kinds() == [EntryKind.RECV, EntryKind.EQUIVOCATION]
    assert b.entries()[1].envelope == forged


def test_seq_beyond_the_window_is_refused() -> None:
    """A seq more than the window ahead is refused before logging."""
    a, b, _ = make_pair()
    env = a.session.send(b.agent.name, CONV, b"x")
    far = replace(env, seq=MAX_WINDOW + 1, prev=sha256(b"p"), sig=b"").signed(a.agent.signer)

    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(far, b"x", a.agent.identity)

    assert caught.value.code is RejectCode.TOO_FAR_AHEAD
    assert b.kinds() == []


def test_replay_far_below_the_gap_free_point_is_stale() -> None:
    """Once B is well past seq 1, a replay of m1 is refused as stale, not delivered."""
    a, b, _ = make_pair()
    first = a.session.send(b.agent.name, CONV, b"0")
    b.session.receive(first, b"0", a.agent.identity)
    for i in range(1, MAX_WINDOW + 1):
        deliver(a, b, str(i).encode())
        a.session.receive(b.session.ack_only(a.agent.name), b"", b.agent.identity)

    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(first, b"0", a.agent.identity)

    assert caught.value.code is RejectCode.STALE


def test_receive_checks_run_before_logging() -> None:
    """Wrong receiver, wrong identity, bad signature and wrong payload are refused unlogged."""
    a, b, _ = make_pair()
    env = a.session.send(b.agent.name, CONV, b"hello")
    cases = [
        (replace(env, receiver=C.name, sig=b"").signed(a.agent.signer), a, RejectCode.NOT_FOR_ME),
        (env, b, RejectCode.WRONG_IDENTITY),
        (replace(env, seq=2, prev=sha256(b"x")), a, RejectCode.BAD_SIGNATURE),
    ]
    for candidate, signer_side, code in cases:
        with pytest.raises(EnvelopeRejectedError) as caught:
            b.session.receive(candidate, b"hello", signer_side.agent.identity)
        assert caught.value.code is code
    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(env, b"tampered", a.agent.identity)
    assert caught.value.code is RejectCode.PAYLOAD_MISMATCH
    assert b.kinds() == []


def test_ack_only_with_a_payload_is_refused() -> None:
    """An ack-only message carries no payload."""
    a, b, _ = make_pair()
    env = a.session.ack_only(b.agent.name)

    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(env, b"sneaky", a.agent.identity)

    assert caught.value.code is RejectCode.PAYLOAD_MISMATCH


def test_broken_prev_link_is_logged_and_still_received() -> None:
    """A prev that does not name the previous message is recorded as ANOMALY, not hidden."""
    a, b, _ = make_pair()
    deliver(a, b, b"1")
    m2 = a.session.send(b.agent.name, CONV, b"2")
    bent = replace(m2, prev=sha256(b"wrong"), sig=b"").signed(a.agent.signer)

    result = b.session.receive(bent, b"2", a.agent.identity)

    assert result.deliver
    assert b.kinds() == [EntryKind.RECV, EntryKind.ANOMALY, EntryKind.RECV]
    assert b.entries()[1].detail == "prev_mismatch"


def test_ack_naming_a_message_never_sent_settles_nothing() -> None:
    """A claim that does not match what A sent is logged as ANOMALY and ignored."""
    a, b, _ = make_pair()
    deliver(a, b)
    reply = b.session.send(a.agent.name, CONV, b"r")
    lying = replace(reply, ack=Ack(1, sha256(b"fake")), sig=b"").signed(b.agent.signer)

    result = a.session.receive(lying, b"r", b.agent.identity)

    assert result.settled == ()
    assert a.kinds()[-1] is EntryKind.ANOMALY
    assert a.entries()[-1].detail == "unknown_ack"


def test_window_blocks_the_33rd_unacked_message() -> None:
    """At most MAX_WINDOW messages to one peer may wait for a receipt."""
    a, b, _ = make_pair()
    sent = [a.session.send(b.agent.name, CONV, b"x") for _ in range(MAX_WINDOW)]
    count = len(a.entries())

    with pytest.raises(WindowFullError):
        a.session.send(b.agent.name, CONV, b"x")
    assert len(a.entries()) == count

    for env in sent:
        b.session.receive(env, b"x", a.agent.identity)
    a.session.receive(b.session.ack_only(a.agent.name), b"", b.agent.identity)
    assert a.session.send(b.agent.name, CONV, b"x").seq == MAX_WINDOW + 1


def test_immediate_policy_asks_for_a_receipt_first() -> None:
    """A message sent with the immediate policy tells the receiver to ack before acting."""
    a, b, _ = make_pair()
    env = a.session.send(b.agent.name, CONV, b"pay", AckPolicy.IMMEDIATE)

    assert b.session.receive(env, b"pay", a.agent.identity).ack_now


def test_ack_only_is_logged_and_not_delivered() -> None:
    """An ack-only envelope has no seq, is logged as ACK and RECV, and is never delivered."""
    a, b, _ = make_pair()
    env = a.session.ack_only(b.agent.name)

    result = b.session.receive(env, b"", a.agent.identity)

    assert (env.kind, env.seq) == (EnvelopeKind.ACK_ONLY, 0)
    assert a.kinds() == [EntryKind.ACK]
    assert not result.deliver and not result.ack_now
