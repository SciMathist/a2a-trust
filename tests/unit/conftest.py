"""Shared fixtures for the unit tests that run sidecars."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from support.sidecars import Pair, make_pair


@pytest.fixture
def anyio_backend() -> str:
    """Run the async tests on asyncio only."""
    return "asyncio"


@pytest.fixture
def pair(tmp_path: Path) -> Iterator[Pair]:
    """Return alpha and beta, joined in process, and close their logs afterwards."""
    built = make_pair(tmp_path)
    yield built
    built.close()
