"""Test the append-only ledger: batches, chaining, sealing, proofs and key rotation."""

import pytest
from support.agents import A, B, C, envelope
from support.clock import FakeClock

from a2a_trust.ledger.log import EntrySpec, Ledger
from a2a_trust.ledger.merkle import merkle_root, verify_proof
from a2a_trust.ledger.records import ZERO_PIN, Block, Entry, EntryKind, Pin, sha256
from a2a_trust.ledger.settings import LedgerSettings
from a2a_trust.ledger.store import MemoryLogStore


def _ledger(
    store: MemoryLogStore | None = None, n_seal: int = 3, clock: FakeClock | None = None
) -> Ledger:
    """Return A's ledger over ``store`` with a small block size."""
    return Ledger(
        store or MemoryLogStore(),
        A.signer,
        A.fingerprint,
        LedgerSettings(n_seal=n_seal, t_seal_ms=5_000),
        clock or FakeClock(),
    )


def _send(seq: int) -> EntrySpec:
    """Return a SEND spec for A's message ``seq`` to B."""
    return EntrySpec.for_envelope(EntryKind.SEND, envelope(seq=seq, prev=sha256(bytes([seq]))))


def _add(ledger: Ledger, count: int) -> list[Entry]:
    """Add ``count`` SEND entries, one batch each."""
    out = []
    for i in range(count):
        with ledger.batch() as b:
            out.append(b.add(_send(i + 2)))
    return out


def test_empty_ledger_pins_zero() -> None:
    """A new ledger's state is the zero pin."""
    assert _ledger().pin() == ZERO_PIN


def test_entries_chain_from_the_state_before_them() -> None:
    """Each entry starts from the previous head, and the pin moves to its head."""
    ledger = _ledger(n_seal=10)
    first, second = _add(ledger, 2)

    assert first.index == 0 and second.index == 1
    assert first.state_before == ZERO_PIN
    assert second.state_before == Pin(ZERO_PIN.block, first.head_after)
    assert ledger.pin() == Pin(ZERO_PIN.block, second.head_after)
    assert first.signature_valid(A.identity.public_key)


def test_one_batch_is_one_commit() -> None:
    """Several entries in one batch are written by one store append."""
    store = MemoryLogStore()
    ledger = _ledger(store, n_seal=10)

    with ledger.batch() as b:
        b.add(_send(2))
        b.add(EntrySpec.gap(EntryKind.MISSING, B.name, 4))

    assert store.commits == 1
    assert len(store.read()) == 2


def test_nothing_is_written_until_the_batch_ends() -> None:
    """Records reach the store only when the batch exits."""
    store = MemoryLogStore()
    ledger = _ledger(store, n_seal=10)

    with ledger.batch() as b:
        b.add(_send(2))
        assert store.read() == []
    assert len(store.read()) == 1


def test_failed_batch_writes_nothing_and_keeps_state() -> None:
    """If the batch raises, the store and the pin are unchanged."""
    store = MemoryLogStore()
    ledger = _ledger(store, n_seal=10)

    with pytest.raises(RuntimeError), ledger.batch() as b:
        b.add(_send(2))
        raise RuntimeError("send failed")

    assert store.read() == []
    assert ledger.pin() == ZERO_PIN


def test_seals_after_n_entries() -> None:
    """The third entry seals block 1 over the three entry hashes."""
    store = MemoryLogStore()
    ledger = _ledger(store)
    entries = _add(ledger, 3)

    block = Block.from_json({k: v for k, v in store.read()[-1].items() if k != "t"})

    assert block.height == 1
    assert (block.first_index, block.last_index) == (0, 2)
    assert block.root == merkle_root([e.entry_hash() for e in entries])
    assert block.last_head == entries[-1].head_after
    assert block.signer == A.fingerprint
    assert block.signature_valid(A.identity.public_key)
    assert ledger.pin() == Pin(block.block_hash(), block.block_hash())


def test_next_block_links_to_the_previous() -> None:
    """Block 2 links to block 1, and its first entry starts from block 1's hash."""
    store = MemoryLogStore()
    ledger = _ledger(store)
    entries = _add(ledger, 6)
    blocks = [r for r in store.read() if r["t"] == "block"]

    first = Block.from_json({k: v for k, v in blocks[0].items() if k != "t"})
    second = Block.from_json({k: v for k, v in blocks[1].items() if k != "t"})
    assert second.prev_block == first.block_hash()
    assert entries[3].state_before == Pin(first.block_hash(), first.block_hash())


def test_seal_if_due_waits_for_t_seal() -> None:
    """A block seals by age only once the oldest open entry is T_SEAL old."""
    clock = FakeClock()
    ledger = _ledger(clock=clock, n_seal=10)
    _add(ledger, 1)

    clock.advance(4_999)
    assert ledger.seal_if_due() is None
    clock.advance(1)
    assert ledger.seal_if_due() is not None
    assert ledger.seal_if_due() is None


def test_forced_seal_with_nothing_open_is_none() -> None:
    """Sealing an empty open block does nothing."""
    assert _ledger().seal() is None


def test_proofs_for_sealed_entries() -> None:
    """Every sealed entry has a proof to its block root; open entries have none."""
    ledger = _ledger()
    entries = _add(ledger, 4)

    for entry in entries[:3]:
        block, proof = ledger.proof(entry.index)
        assert verify_proof(entry.entry_hash(), proof, block.root)
    with pytest.raises(KeyError):
        ledger.proof(entries[3].index)


def test_rotate_seals_then_signs_with_the_new_key() -> None:
    """Rotation seals the open entries under the old key, then uses the new one."""
    store = MemoryLogStore()
    ledger = _ledger(store, n_seal=10)
    old = _add(ledger, 1)[0]

    ledger.rotate(C.signer, C.fingerprint)
    new = _add(ledger, 1)[0]
    ledger.seal()

    blocks = [r for r in store.read() if r["t"] == "block"]
    assert [b["signer"] for b in blocks] == [str(A.fingerprint), str(C.fingerprint)]
    assert old.signature_valid(A.identity.public_key)
    assert new.signature_valid(C.identity.public_key)


def test_reopen_continues_the_chain() -> None:
    """A ledger reopened on the same store continues index, pin and open block."""
    store = MemoryLogStore()
    first = _ledger(store)
    _add(first, 4)

    reopened = _ledger(store)
    entry = _add(reopened, 1)[0]

    assert reopened.pin() == Pin(entry.state_before.block, entry.head_after)
    assert entry.index == 4
    assert entry.state_before == first.pin()
