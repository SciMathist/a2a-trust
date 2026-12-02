"""Run the three traces of the audit ledger spec, section 8, and audit the resulting logs."""

from dataclasses import replace

import pytest
from support.agents import A, B, C
from support.clock import FakeClock
from support.pair import CONV, SETTINGS, Side, make_pair, make_side

from a2a_trust.ledger.auditor import FindingCode, audit
from a2a_trust.ledger.log import EntrySpec
from a2a_trust.ledger.records import ZERO_PIN, Block, EntryKind, Envelope, Pin
from a2a_trust.ledger.session import EnvelopeRejectedError, RejectCode

IDENTITIES = {agent.fingerprint: agent.identity for agent in (A, B, C)}
SEND, RECV, ACK = EntryKind.SEND, EntryKind.RECV, EntryKind.ACK
MISSING, CLOSED, TIMEOUT = EntryKind.MISSING, EntryKind.CLOSED, EntryKind.TIMEOUT


def _held(holder: Side, sender: Side) -> list[Envelope]:
    """Return the envelopes ``holder`` logged from ``sender``."""
    return [
        e.envelope
        for e in holder.entries()
        if e.kind is RECV and e.envelope is not None and e.envelope.sender == sender.agent.name
    ]


def _blocks(side: Side) -> list[Block]:
    """Return the sealed blocks of ``side``'s log."""
    return [
        Block.from_json({k: v for k, v in r.items() if k != "t"})
        for r in side.store.read()
        if r["t"] == "block"
    ]


# ---------- trace 1: A talking to X and Y, N_SEAL = 3 ----------


def _trace_1() -> tuple[Side, Side, Side, list[Envelope]]:
    """Run trace 1; return A, X, Y and A's messages m1..m4."""
    clock = FakeClock()
    settings = replace(SETTINGS, n_seal=3)
    a, x, y = (make_side(agent, clock, settings) for agent in (A, B, C))
    m1 = a.session.send(x.agent.name, CONV, b"m1")
    m2 = a.session.send(y.agent.name, CONV, b"m2")
    x.session.receive(m1, b"m1", A.identity)
    y.session.receive(m2, b"m2", A.identity)
    r2 = y.session.send(A.name, CONV, b"r2")
    r1 = x.session.send(A.name, CONV, b"r1")
    a.session.receive(r2, b"r2", y.agent.identity)  # Y's reply arrives first
    a.session.receive(r1, b"r1", x.agent.identity)
    m3 = a.session.send(x.agent.name, CONV, b"m3")
    m4 = a.session.send(y.agent.name, CONV, b"m4")
    x.session.receive(m3, b"m3", A.identity)
    y.session.receive(m4, b"m4", A.identity)
    return a, x, y, [m1, m2, m3, m4]


def _settle_trace_1(a: Side, x: Side, y: Side) -> None:
    """Finish trace 1 with receipts for m3 and m4, so the log is quiet."""
    a.session.receive(x.session.ack_only(A.name), b"", x.agent.identity)
    a.session.receive(y.session.ack_only(A.name), b"", y.agent.identity)


def test_trace_1_entries_and_exact_pins() -> None:
    """A's log is SEND, SEND, RECV | RECV, SEND, SEND, with the spec's pins."""
    a, _, _, (m1, m2, m3, m4) = _trace_1()
    e = a.entries()
    b1, b2 = _blocks(a)

    assert a.kinds() == [SEND, SEND, RECV, RECV, SEND, SEND]
    assert (b1.first_index, b1.last_index, b2.first_index, b2.last_index) == (0, 2, 3, 5)
    assert m1.pin == ZERO_PIN
    assert m2.pin == Pin(ZERO_PIN.block, e[0].head_after)
    assert m3.pin == Pin(b1.block_hash(), e[3].head_after)
    assert m4.pin == Pin(b1.block_hash(), e[4].head_after)
    assert e[3].state_before == Pin(b1.block_hash(), b1.block_hash())


def test_trace_1_audits_clean_with_both_peers_pins() -> None:
    """A's log passes with the pins X and Y hold, once m3 and m4 are receipted."""
    a, x, y, _ = _trace_1()
    _settle_trace_1(a, x, y)

    report = audit(A.name, a.store.read(), [*_held(x, a), *_held(y, a)], IDENTITIES)

    assert report.clean


@pytest.mark.parametrize(
    ("damage", "expected"),
    [
        ("delete_e3", FindingCode.INDEX_GAP),
        ("swap_e3_e4", FindingCode.STATE_MISMATCH),
        ("rewrite_and_resign", FindingCode.PIN_MISMATCH),
    ],
)
def test_trace_1_damage_is_caught(damage: str, expected: FindingCode) -> None:
    """The spec's three attacks on trace 1 are each found."""
    a, x, y, _ = _trace_1()
    _settle_trace_1(a, x, y)
    records = a.store.read()
    if damage == "delete_e3":
        del records[2]
    elif damage == "swap_e3_e4":
        records[2], records[4] = records[4], records[2]
    else:
        records = _rewritten_without_e3(a)

    report = audit(A.name, records, [*_held(x, a), *_held(y, a)], IDENTITIES)

    assert expected in {f.code for f in report.problems}


def _rewritten_without_e3(a: Side) -> list[dict[str, object]]:
    """Return A's log rebuilt and re-signed by A without entry e3, as a forger would."""
    forged = make_side(A, FakeClock(), replace(SETTINGS, n_seal=3))
    for entry in a.entries():
        if entry.index == 2:
            continue
        with forged.ledger.batch() as batch:
            batch.add(
                EntrySpec(
                    entry.kind, entry.peer, entry.conv, entry.seq, entry.obj_hash, entry.envelope
                )
            )
    return forged.store.read()


# ---------- trace 2: m2 is lost, reported missing, resent ----------


def test_trace_2_lost_message_is_reported_and_resent() -> None:
    """B acks 1 and 3, reports 2 after the window, A resends m2, and both logs audit clean."""
    a, b, clock = make_pair()
    m1 = a.session.send(B.name, CONV, b"1")
    m2 = a.session.send(B.name, CONV, b"2")  # lost in the network
    m3 = a.session.send(B.name, CONV, b"3")
    b.session.receive(m1, b"1", A.identity)
    b.session.receive(m3, b"3", A.identity)
    reply = b.session.send(A.name, CONV, b"r")
    a.session.receive(reply, b"r", B.identity)
    clock.advance(1_000)
    report = b.session.ack_only(A.name)
    resend = a.session.receive(report, b"", B.identity).resend
    b.session.receive(resend[0].envelope, resend[0].payload, A.identity)
    final = b.session.ack_only(A.name)
    a.session.receive(final, b"", B.identity)
    b.session.receive(a.session.ack_only(B.name), b"", A.identity)

    assert resend[0].envelope == m2
    assert reply.ack.also == ((3, m3.obj_hash()),)
    assert final.ack.upto == 3
    assert a.kinds() == [SEND, SEND, SEND, RECV, RECV, RECV, ACK]
    assert b.kinds() == [RECV, RECV, SEND, MISSING, ACK, RECV, ACK, RECV]
    assert audit(A.name, a.store.read(), _held(b, a), IDENTITIES).clean
    assert audit(B.name, b.store.read(), _held(a, b), IDENTITIES).clean


# ---------- trace 3: m2 never arrives, A gives up ----------


def test_trace_3_abandoned_message_is_closed_on_both_sides() -> None:
    """A gives up on 2, B closes it and moves on, the late m2 is refused, both audit clean."""
    a, b, clock = make_pair()
    m1 = a.session.send(B.name, CONV, b"1")
    m2 = a.session.send(B.name, CONV, b"2")
    m3 = a.session.send(B.name, CONV, b"3")
    b.session.receive(m1, b"1", A.identity)
    b.session.receive(m3, b"3", A.identity)
    clock.advance(1_000)
    a.session.receive(b.session.ack_only(A.name), b"", B.identity)

    clock.advance(119_000)
    due = a.session.tick()
    notice = a.session.ack_only(B.name)
    b.session.receive(notice, b"", A.identity)
    closing = b.session.ack_only(A.name)
    a.session.receive(closing, b"", B.identity)

    assert [t.seq for t in due.timed_out] == [2]
    assert notice.abandoned == (2,)
    assert closing.ack.upto == 3
    assert a.kinds() == [SEND, SEND, SEND, RECV, TIMEOUT, ACK, RECV]
    assert b.kinds() == [RECV, RECV, MISSING, ACK, RECV, CLOSED, ACK]
    with pytest.raises(EnvelopeRejectedError) as caught:
        b.session.receive(m2, b"2", A.identity)
    assert caught.value.code is RejectCode.ABANDONED
    a_report = audit(A.name, a.store.read(), _held(b, a), IDENTITIES)
    assert a_report.clean
    assert [f.code for f in a_report.notes] == [FindingCode.TIMED_OUT]
    assert audit(B.name, b.store.read(), _held(a, b), IDENTITIES).clean
