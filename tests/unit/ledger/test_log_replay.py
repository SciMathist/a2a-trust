"""Test that a reopened ledger refuses a log that does not form one valid chain."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.agents import A, envelope
from support.clock import FakeClock

from a2a_trust.ledger.log import EntrySpec, Ledger, LedgerCorruptError
from a2a_trust.ledger.records import EntryKind, sha256
from a2a_trust.ledger.settings import LedgerSettings
from a2a_trust.ledger.store import FileLogStore

Records = list[dict[str, Any]]


def _open(path: Path) -> Ledger:
    """Open A's ledger on ``path`` with three entries per block."""
    return Ledger(
        FileLogStore(path), A.signer, A.fingerprint, LedgerSettings(n_seal=3), FakeClock()
    )


def _write_log(path: Path, entries: int = 5) -> Records:
    """Write ``entries`` SEND entries (a block of 3, then open ones); return the records."""
    ledger = _open(path)
    for seq in range(1, entries + 1):
        prev = sha256(bytes([seq - 1])) if seq > 1 else bytes(32)
        with ledger.batch() as b:
            b.add(EntrySpec.for_envelope(EntryKind.SEND, envelope(seq=seq, prev=prev)))
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _rewrite(path: Path, records: Records) -> None:
    """Replace the log file with ``records``."""
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _set(index: int, key: str, value: Any) -> Callable[[Records], Records]:
    """Return a change that sets one field of one record."""

    def change(records: Records) -> Records:
        """Apply the field change."""
        records[index][key] = value
        return records

    return change


def _drop(index: int) -> Callable[[Records], Records]:
    """Return a change that deletes one record."""
    return lambda records: records[:index] + records[index + 1 :]


def _swap(i: int, j: int) -> Callable[[Records], Records]:
    """Return a change that swaps two records."""

    def change(records: Records) -> Records:
        """Apply the swap."""
        records[i], records[j] = records[j], records[i]
        return records

    return change


def test_a_clean_log_reopens(tmp_path: Path) -> None:
    """An untouched log reopens and continues from its last state."""
    path = tmp_path / "ledger.jsonl"
    _write_log(path)

    assert _open(path).pin() is not None


@pytest.mark.parametrize(
    "change",
    [
        _set(0, "ts", 1),  # content edited, head no longer matches
        _drop(1),  # entry deleted
        _swap(4, 5),  # entries reordered
        _set(3, "root", "00" * 32),  # block root replaced
        _set(3, "last_head", "11" * 32),  # block names another head
        _set(3, "height", 2),  # block height skips
        _drop(3),  # block deleted: next entry no longer follows
        _set(0, "t", "other"),  # unknown record type
        _set(0, "obj_hash", "zz"),  # unparseable field
    ],
    ids=[
        "edited",
        "deleted",
        "reordered",
        "root",
        "last_head",
        "height",
        "block_deleted",
        "unknown_type",
        "unparseable",
    ],
)
def test_reopen_refuses_a_broken_chain(
    tmp_path: Path, change: Callable[[Records], Records]
) -> None:
    """Each kind of damage is found when the ledger opens."""
    path = tmp_path / "ledger.jsonl"
    _rewrite(path, change(_write_log(path)))

    with pytest.raises(LedgerCorruptError):
        _open(path)


def test_rewritten_entry_with_recomputed_head_still_breaks_the_next_link(tmp_path: Path) -> None:
    """Fixing one entry's own head does not help: the next entry no longer follows it."""
    path = tmp_path / "ledger.jsonl"
    records = _write_log(path)
    records[4]["ts"] = 1
    records[4]["head_after"] = "22" * 32

    _rewrite(path, records)

    with pytest.raises(LedgerCorruptError):
        _open(path)
