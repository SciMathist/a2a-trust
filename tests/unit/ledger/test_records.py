"""Test ledger records: envelopes, acks, entries and blocks."""

import copy
from dataclasses import replace
from typing import Any

import pytest
from support.agents import A, B, envelope

from a2a_trust.ledger.codec import encode_header
from a2a_trust.ledger.records import (
    MAX_WINDOW,
    ZERO,
    ZERO_PIN,
    Ack,
    Block,
    Entry,
    EntryKind,
    Envelope,
    EnvelopeKind,
    Pin,
    RecordError,
    gap_id,
    sha256,
)

H1, H2 = sha256(b"one"), sha256(b"two")


# ---------- envelopes ----------


def test_envelope_signature_round_trips() -> None:
    """A signed envelope verifies with the sender's key and not with another."""
    env = envelope()

    assert env.signature_valid(A.identity.public_key)
    assert not env.signature_valid(B.identity.public_key)


def test_changed_field_breaks_the_signature() -> None:
    """Any change to a signed field invalidates the signature."""
    env = envelope()

    assert not replace(env, seq=2, prev=H1).signature_valid(A.identity.public_key)


def test_header_round_trip_is_exact_and_deterministic() -> None:
    """Encoding and decoding gives the same envelope, and the header never varies."""
    env = envelope(ack=Ack(1, H1, ((3, H2),), (2,)), abandoned=(40, 41))

    assert Envelope.decode(env.encode()) == env
    assert env.encode() == envelope(ack=Ack(1, H1, ((3, H2),), (2,)), abandoned=(40, 41)).encode()


def test_unsigned_envelope_cannot_be_encoded() -> None:
    """Only signed envelopes go on the wire."""
    with pytest.raises(RecordError, match="not signed"):
        envelope(signed=False).encode()


def test_ack_only_envelope_has_no_seq_or_payload() -> None:
    """An ack-only envelope carries only a receipt."""
    env = envelope(kind=EnvelopeKind.ACK_ONLY, seq=0, payload_hash=ZERO, conv=None)

    assert Envelope.decode(env.encode()) == env


@pytest.mark.parametrize(
    "changes",
    [
        {"seq": 0},
        {"seq": 1, "prev": H1},
        {"kind": EnvelopeKind.ACK_ONLY},
        {"kind": EnvelopeKind.ACK_ONLY, "seq": 0, "payload_hash": ZERO, "prev": H1},
        {"abandoned": (2, 1)},
        {"abandoned": (0,)},
        {"abandoned": tuple(range(1, MAX_WINDOW + 2))},
        {"conv": b"short"},
        {"sig": b"x" * 10},
    ],
)
def test_envelope_rules(changes: dict[str, Any]) -> None:
    """Kind-specific and structural rules are enforced at construction."""
    with pytest.raises(RecordError):
        envelope(signed=False, **changes)


def test_sender_and_receiver_must_differ() -> None:
    """An agent cannot send an envelope to itself."""
    with pytest.raises(RecordError):
        envelope(A, A, signed=False)


def test_abandoned_seqs_need_no_window() -> None:
    """Abandoned seqs may be far above zero; only order and count are limited."""
    assert envelope(abandoned=(500, 900)).abandoned == (500, 900)


# ---------- acks ----------


@pytest.mark.parametrize(
    "args",
    [
        (0, H1, (), ()),
        (5, H1, ((5, H2),), ()),
        (5, H1, ((5 + MAX_WINDOW + 1, H2),), ()),
        (5, H1, ((7, H2), (6, H1)), ()),
        (5, H1, ((7, ZERO),), ()),
        (5, H1, (), (5,)),
        (5, H1, ((7, H2),), (7,)),
        (-1, ZERO, (), ()),
    ],
)
def test_ack_rules(args: tuple[Any, ...]) -> None:
    """Acks sit above upto, inside the window, sorted, and never both received and missing."""
    with pytest.raises(RecordError):
        Ack(*args)


def test_ack_round_trips() -> None:
    """An ack survives its JSON form."""
    ack = Ack(4, H1, ((6, H2), (8, H1)), (5, 7))

    assert Ack.from_json(ack.to_json()) == ack


# ---------- untrusted parsing ----------


def _json(**changes: Any) -> dict[str, Any]:
    """Return a signed envelope's JSON with ``changes`` applied; ``None`` deletes a key."""
    data = copy.deepcopy(envelope().to_json())
    for key, value in changes.items():
        if value is None:
            data.pop(key)
        else:
            data[key] = value
    return data


@pytest.mark.parametrize(
    "data",
    [
        _json(extra=1),
        _json(seq=None),
        _json(v=2),
        _json(seq=True),
        _json(seq="1"),
        _json(prev="AB" * 32),
        _json(prev="ab" * 31),
        _json(sender="ans://bad"),
        _json(sender_cert="SHA256:" + "AB" * 32),
        _json(kind="other"),
        _json(sig=""),
        _json(abandoned=list(range(1, MAX_WINDOW + 2))),
        _json(ack={"upto": 0, "upto_hash": ZERO.hex(), "also": [[1]], "missing": []}),
        _json(ack={"upto": 0, "upto_hash": ZERO.hex(), "also": [], "missing": [], "x": 1}),
        _json(pin={"block": ZERO.hex()}),
    ],
)
def test_from_json_rejects_malformed_input(data: dict[str, Any]) -> None:
    """Unknown, missing, mistyped or non-canonical fields are rejected."""
    with pytest.raises(RecordError):
        Envelope.from_json(data)


def test_decode_rejects_a_bad_header() -> None:
    """A header that is not a canonical envelope is rejected as a record error."""
    with pytest.raises(RecordError):
        Envelope.decode("!!!")
    with pytest.raises(RecordError):
        Envelope.decode(encode_header({"v": 1}))


# ---------- entries ----------


def _send_entry(**changes: Any) -> Entry:
    """Return an unsigned SEND entry for a fresh envelope from A to B."""
    env = envelope()
    fields: dict[str, Any] = {
        "index": 0,
        "kind": EntryKind.SEND,
        "ts": 1000,
        "peer": B.name,
        "conv": env.conv,
        "seq": 1,
        "obj_hash": env.obj_hash(),
        "envelope": env,
        "detail": None,
        "state_before": ZERO_PIN,
    }
    fields.update(changes)
    return Entry(**fields)


def test_entry_chains_and_signs() -> None:
    """A chained entry has a valid head and a valid signature."""
    entry = _send_entry().chained(A.signer)

    assert entry.head_valid()
    assert entry.signature_valid(A.identity.public_key)
    assert entry.head_after == sha256(ZERO + entry.entry_hash())


def test_entry_round_trips_and_detects_tampering() -> None:
    """A stored entry reads back equal; a changed field breaks head and signature."""
    entry = _send_entry().chained(A.signer)
    tampered = replace(entry, ts=2000)

    assert Entry.from_json(entry.to_json()) == entry
    assert not tampered.head_valid()
    assert not tampered.signature_valid(A.identity.public_key)


@pytest.mark.parametrize(
    "changes",
    [
        {"peer": A.name},
        {"seq": 2},
        {"obj_hash": H1},
        {"conv": None},
        {"kind": EntryKind.TIMEOUT},
        {"detail": "Bad Detail"},
    ],
)
def test_entry_must_agree_with_its_envelope(changes: dict[str, Any]) -> None:
    """Peer, seq, conv and hash copies must match the stored envelope."""
    with pytest.raises(RecordError):
        _send_entry(**changes)


def test_recv_entry_names_the_sender_as_peer() -> None:
    """For a RECV, the peer is the envelope's sender."""
    env = envelope()
    entry = _send_entry(kind=EntryKind.RECV, peer=A.name)

    assert entry.peer == env.sender


def test_gap_entries_name_peer_and_seq() -> None:
    """MISSING and CLOSED entries carry the gap id of their peer and seq."""
    good = _send_entry(
        kind=EntryKind.MISSING, envelope=None, conv=None, seq=2, obj_hash=gap_id(B.name, 2)
    )

    assert good.obj_hash == gap_id(B.name, 2)
    with pytest.raises(RecordError):
        _send_entry(kind=EntryKind.CLOSED, envelope=None, conv=None, seq=2, obj_hash=H1)


def test_timeout_entry_needs_a_seq() -> None:
    """A TIMEOUT names the seq it gave up on."""
    with pytest.raises(RecordError):
        _send_entry(kind=EntryKind.TIMEOUT, envelope=None, seq=0, detail="deadline")


# ---------- blocks ----------


def _block(**changes: Any) -> Block:
    """Return an unsigned block."""
    fields: dict[str, Any] = {
        "height": 1,
        "prev_block": ZERO,
        "root": H1,
        "first_index": 0,
        "last_index": 2,
        "last_head": H2,
        "ts": 5000,
        "signer": A.fingerprint,
    }
    fields.update(changes)
    return Block(**fields)


def test_block_signs_round_trips_and_hashes() -> None:
    """A signed block verifies, reads back equal, and its hash covers the signature."""
    block = _block().signed(A.signer)

    assert block.signature_valid(A.identity.public_key)
    assert Block.from_json(block.to_json()) == block
    assert block.block_hash() != _block().block_hash()


def test_block_signature_is_not_an_entry_signature() -> None:
    """Purpose tags keep a block signature from verifying as anything else."""
    block = _block().signed(A.signer)

    assert not replace(block, root=H2).signature_valid(A.identity.public_key)


@pytest.mark.parametrize("changes", [{"height": 0}, {"first_index": 3}, {"root": b"x"}])
def test_block_rules(changes: dict[str, Any]) -> None:
    """Height starts at 1, the index range is ordered, hashes are 32 bytes."""
    with pytest.raises(RecordError):
        _block(**changes)


def test_pin_round_trips() -> None:
    """A pin survives its JSON form."""
    pin = Pin(H1, H2)

    assert Pin.from_json(pin.to_json()) == pin
