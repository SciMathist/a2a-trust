"""Test the auditor against honest logs and against each kind of tampering or cheating."""

from dataclasses import replace
from typing import Any

from support.agents import A, B, C, envelope
from support.pair import CONV, Side, deliver, make_pair

from a2a_trust.ledger.auditor import AuditReport, FindingCode, audit
from a2a_trust.ledger.log import EntrySpec
from a2a_trust.ledger.records import Ack, EntryKind, Envelope, sha256

IDENTITIES = {A.fingerprint: A.identity, B.fingerprint: B.identity}


def _held(holder: Side, sender: Side) -> list[Envelope]:
    """Return the envelopes ``holder`` received from ``sender``, as a peer would keep them."""
    return [
        e.envelope
        for e in holder.entries()
        if e.kind is EntryKind.RECV
        and e.envelope is not None
        and e.envelope.sender == sender.agent.name
    ]


def _audit(side: Side, peer: Side, records: list[dict[str, Any]] | None = None) -> AuditReport:
    """Audit ``side``'s log with the envelopes ``peer`` holds from it."""
    return audit(
        side.agent.name,
        side.store.read() if records is None else records,
        _held(peer, side),
        IDENTITIES,
    )


def _codes(report: AuditReport) -> set[FindingCode]:
    """Return the problem codes of a report."""
    return {f.code for f in report.problems}


def _honest_exchange() -> tuple[Side, Side]:
    """Run a request, a reply and a final receipt, with a block sealed in between."""
    a, b, _ = make_pair()
    deliver(a, b, b"request")
    reply = b.session.send(A.name, CONV, b"reply")
    a.session.receive(reply, b"reply", B.identity)
    a.ledger.seal()
    b.session.receive(a.session.ack_only(B.name), b"", A.identity)
    return a, b


def test_honest_logs_are_clean() -> None:
    """Both sides of an honest exchange pass the audit."""
    a, b = _honest_exchange()

    assert _audit(a, b).clean
    assert _audit(b, a).clean


def test_timed_out_message_is_a_note_not_a_problem() -> None:
    """A message that was never receipted but timed out is reported as a note."""
    a, b, clock = make_pair()
    a.session.send(B.name, CONV, b"x")
    clock.advance(120_000)
    a.session.tick()

    report = _audit(a, b)

    assert report.clean
    assert [f.code for f in report.notes] == [FindingCode.TIMED_OUT]


def test_message_with_no_receipt_and_no_timeout_is_a_problem() -> None:
    """A SEND with neither a receipt nor a TIMEOUT breaks the rules."""
    a, b, _ = make_pair()
    a.session.send(B.name, CONV, b"x")

    assert _codes(_audit(a, b)) == {FindingCode.NO_RECEIPT}


def test_edited_entry_is_found() -> None:
    """Changing one stored entry breaks its head and its signature."""
    a, b = _honest_exchange()
    records = a.store.read()
    records[0]["ts"] += 1

    assert {FindingCode.HEAD_MISMATCH, FindingCode.BAD_ENTRY_SIGNATURE} <= _codes(
        _audit(a, b, records)
    )


def test_deleted_entry_is_found() -> None:
    """Removing the RECV of B's reply breaks the index, the block root and the receipts."""
    a, b = _honest_exchange()
    records = a.store.read()
    del records[1]

    assert _codes(_audit(a, b, records)) == {
        FindingCode.INDEX_GAP,
        FindingCode.BLOCK_MISMATCH,
        FindingCode.NO_RECEIPT,
        FindingCode.ACKED_UNLOGGED,
    }


def test_rewritten_and_resigned_log_is_caught_by_the_peer_pins() -> None:
    """A fully re-signed log without the first message still cannot match what B holds."""
    a, b = _honest_exchange()
    forged, _, _ = make_pair()
    for entry in a.entries()[1:]:
        with forged.ledger.batch() as batch:
            batch.add(
                EntrySpec(
                    entry.kind,
                    entry.peer,
                    entry.conv,
                    entry.seq,
                    entry.obj_hash,
                    entry.envelope,
                    entry.detail,
                )
            )

    report = _audit(forged, b)

    assert FindingCode.HELD_NOT_IN_LOG in _codes(report)
    assert FindingCode.PIN_MISMATCH in _codes(report)


def test_block_signed_by_an_unknown_certificate_is_found() -> None:
    """Every block must name one of the agent's own certificates."""
    a, b = _honest_exchange()

    report = audit(A.name, a.store.read(), _held(b, a), {B.fingerprint: B.identity})

    assert FindingCode.UNKNOWN_SIGNER in _codes(report)


def test_two_held_envelopes_with_one_seq_prove_equivocation() -> None:
    """A peer holding two different signed messages with seq 1 proves the sender cheated."""
    a, b = _honest_exchange()
    other = replace(_held(b, a)[0], payload_hash=sha256(b"other"), sig=b"").signed(A.signer)

    report = audit(A.name, a.store.read(), [*_held(b, a), other], IDENTITIES)

    assert FindingCode.EQUIVOCATION in _codes(report)


def test_peer_ack_for_a_message_never_sent_is_found() -> None:
    """A RECV whose ack names a message the agent never sent is a problem."""
    a, b, _ = make_pair()
    deliver(a, b)
    honest = b.session.ack_only(A.name)
    lying = replace(honest, ack=Ack(1, sha256(b"fake")), sig=b"").signed(B.signer)
    a.session.receive(lying, b"", B.identity)

    assert FindingCode.ACK_FOR_UNSENT in _codes(_audit(a, b))


def test_skipped_seq_and_broken_prev_are_found() -> None:
    """The agent's own numbering must be 1, 2, 3 with an unbroken prev chain."""
    a, _, _ = make_pair()
    with a.ledger.batch() as batch:
        for env in (
            envelope(seq=1),
            envelope(seq=3, prev=sha256(b"x")),
            envelope(seq=4, prev=sha256(b"y")),
        ):
            batch.add(
                EntrySpec.for_envelope(
                    EntryKind.SEND, replace(env, pin=batch.pin(), sig=b"").signed(A.signer)
                )
            )

    codes = {f.code for f in audit(A.name, a.store.read(), [], IDENTITIES).problems}

    assert {FindingCode.SEQ_SKIPPED, FindingCode.PREV_BROKEN} <= codes


def test_unreported_gap_is_found_and_reporting_clears_it() -> None:
    """B holding 1 and 3 must report 2 missing; once reported, the gap is fine."""
    a, b, clock = make_pair()
    m1 = a.session.send(B.name, CONV, b"1")
    a.session.send(B.name, CONV, b"2")
    m3 = a.session.send(B.name, CONV, b"3")
    b.session.receive(m1, b"1", A.identity)
    b.session.receive(m3, b"3", A.identity)

    assert FindingCode.GAP_UNREPORTED in _codes(_audit(b, a))
    clock.advance(1_000)
    b.session.ack_only(A.name)
    assert FindingCode.GAP_UNREPORTED not in _codes(_audit(b, a))


def test_ack_claiming_an_unlogged_message_is_found() -> None:
    """An ack that claims more than the agent logged is a problem."""
    a, b, _ = make_pair()
    deliver(a, b)
    with b.ledger.batch() as batch:
        forged = Envelope(
            **{
                **_envelope_fields(b, A.name),
                "ack": Ack(2, sha256(b"never logged")),
                "pin": batch.pin(),
            }
        ).signed(B.signer)
        batch.add(EntrySpec.for_envelope(EntryKind.SEND, forged))

    assert FindingCode.ACKED_UNLOGGED in _codes(_audit(b, a))


def test_gap_closed_without_the_peers_word_is_found() -> None:
    """A CLOSED entry needs a received envelope that abandoned that seq."""
    a, b, _ = make_pair()
    deliver(a, b)
    with b.ledger.batch() as batch:
        batch.add(EntrySpec.gap(EntryKind.CLOSED, A.name, 2))

    assert FindingCode.CLOSED_NOT_ABANDONED in _codes(_audit(b, a))


def test_receipt_signed_by_an_unknown_certificate_is_found() -> None:
    """A receipt counts only if the certificate it names is known and matches the sender."""
    a, b = _honest_exchange()

    report = audit(
        A.name, a.store.read(), _held(b, a), {A.fingerprint: A.identity, C.fingerprint: C.identity}
    )

    assert FindingCode.BAD_RECEIPT_SIGNATURE in _codes(report)


def _envelope_fields(side: Side, peer: Any) -> dict[str, Any]:
    """Return the fields of a fresh seq-1 message from ``side`` to ``peer``."""
    env = envelope(side.agent, A if peer == A.name else B, signed=False)
    return {name: getattr(env, name) for name in env.__dataclass_fields__ if name != "sig"}
