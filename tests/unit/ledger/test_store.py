"""Test the log stores."""

from pathlib import Path

import pytest

from a2a_trust.ledger.store import FileLogStore, LogCorruptError, MemoryLogStore

RECORDS = [{"t": "entry", "index": 0}, {"t": "entry", "index": 1}, {"t": "block", "height": 1}]


def test_memory_store_round_trips_and_counts_commits() -> None:
    """The memory store returns copies and counts one commit per append."""
    store = MemoryLogStore()
    store.append(RECORDS[:2])
    store.append(RECORDS[2:])

    assert store.read() == RECORDS
    assert store.commits == 2


def test_file_store_round_trips_across_reopen(tmp_path: Path) -> None:
    """Records written by one store are read back by a new one."""
    path = tmp_path / "log" / "ledger.jsonl"
    first = FileLogStore(path)
    first.append(RECORDS)
    first.close()

    assert FileLogStore(path).read() == RECORDS


def test_one_fsync_per_append_batch(tmp_path: Path) -> None:
    """Group commit: three records in one call cost one fsync."""
    calls: list[int] = []
    store = FileLogStore(tmp_path / "ledger.jsonl", fsync=calls.append)

    store.append(RECORDS)
    store.append([])
    store.close()

    assert len(calls) == 1


def test_lines_are_canonical_json(tmp_path: Path) -> None:
    """Each line is canonical JSON: sorted keys, no spaces."""
    path = tmp_path / "ledger.jsonl"
    store = FileLogStore(path)
    store.append([{"b": 1, "a": 2}])
    store.close()

    assert path.read_bytes() == b'{"a":2,"b":1}\n'


def test_torn_last_line_is_ignored_then_cut(tmp_path: Path) -> None:
    """A partial last line is skipped on read and removed before the next append."""
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(b'{"index":0}\n{"index":1,"t')

    assert FileLogStore(path).read() == [{"index": 0}]
    store = FileLogStore(path)
    store.append([{"index": 1}])
    store.close()
    assert path.read_bytes() == b'{"index":0}\n{"index":1}\n'


@pytest.mark.parametrize("content", [b'{"a":1}\nnot json\n{"b":2}\n', b"[1]\n", b"\xff\n"])
def test_bad_complete_line_is_corruption(tmp_path: Path, content: bytes) -> None:
    """A complete line that is not a JSON object is corruption."""
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(content)

    with pytest.raises(LogCorruptError):
        FileLogStore(path).read()


def test_missing_file_reads_empty(tmp_path: Path) -> None:
    """A log that was never written is empty."""
    assert FileLogStore(tmp_path / "none.jsonl").read() == []
