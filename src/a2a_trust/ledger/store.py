"""Storage strategies for the append-only log: one canonical JSON object per line.

``append`` is a group commit: it writes every record of one call, then flushes
and fsyncs once. A crash can leave a last line with no newline. Its fsync never
returned, so nothing it recorded was sent or delivered: reading ignores it and
the next append cuts it off. A bad line anywhere else is corruption.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from .codec import canonical


class LogCorruptError(Exception):
    """Raised when stored records cannot be read back."""


class LogStore(Protocol):
    """Strategy that keeps the log's records durably, in order."""

    def append(self, records: Sequence[dict[str, Any]]) -> None:
        """Write ``records`` durably; return only after they are on stable storage."""
        ...

    def read(self) -> list[dict[str, Any]]:
        """Return every stored record, in order.

        Raises:
            LogCorruptError: If a stored record cannot be read.
        """
        ...


class MemoryLogStore:
    """Keep records in memory, encoded as on disk, for tests."""

    def __init__(self) -> None:
        """Start empty."""
        self._lines: list[bytes] = []
        self.commits = 0

    def append(self, records: Sequence[dict[str, Any]]) -> None:
        """Store the canonical bytes of ``records`` as one commit."""
        self._lines.extend(canonical(record) for record in records)
        self.commits += 1

    def read(self) -> list[dict[str, Any]]:
        """Return copies of the stored records."""
        return [json.loads(line) for line in self._lines]


class FileLogStore:
    """Keep records in a JSON-lines file, fsynced once per append."""

    def __init__(self, path: Path, fsync: Callable[[int], None] = os.fsync) -> None:
        """Use ``path``; it need not exist yet. ``fsync`` is injected for tests."""
        self._path = path
        self._fsync = fsync
        self._file: BinaryIO | None = None

    def append(self, records: Sequence[dict[str, Any]]) -> None:
        """Write ``records``, then flush and fsync once."""
        if not records:
            return
        file = self._handle()
        file.write(b"".join(canonical(record) + b"\n" for record in records))
        file.flush()
        self._fsync(file.fileno())

    def read(self) -> list[dict[str, Any]]:
        """Return every complete record; ignore a torn last line.

        Raises:
            LogCorruptError: If a complete line is not a JSON object.
        """
        if not self._path.exists():
            return []
        lines = self._path.read_bytes().split(b"\n")
        records = []
        for number, line in enumerate(lines[:-1], start=1):
            try:
                record = json.loads(line)
            except (UnicodeDecodeError, ValueError):
                raise LogCorruptError(f"line {number} is not JSON") from None
            if not isinstance(record, dict):
                raise LogCorruptError(f"line {number} is not an object")
            records.append(record)
        return records

    def close(self) -> None:
        """Close the file if it is open."""
        if self._file is not None:
            self._file.close()
            self._file = None

    def _handle(self) -> BinaryIO:
        """Open the file for appending, cutting off a torn last line first."""
        if self._file is None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            file = open(self._path, "a+b")  # kept open across appends; closed by close()
            _cut_torn_tail(file)
            self._file = file
        return self._file


def _cut_torn_tail(file: BinaryIO) -> None:
    """Truncate ``file`` after its last newline if its end is a partial line."""
    size = file.seek(0, os.SEEK_END)
    if size == 0:
        return
    file.seek(0)
    data = file.read()
    if data.endswith(b"\n"):
        return
    file.truncate(data.rfind(b"\n") + 1)
    file.seek(0, os.SEEK_END)
