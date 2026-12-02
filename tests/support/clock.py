"""A controllable millisecond clock for deterministic tests."""

from __future__ import annotations


class FakeClock:
    """Return a fixed time in milliseconds until a test moves it."""

    def __init__(self, start_ms: int = 1_000_000) -> None:
        """Start at ``start_ms``."""
        self.now_ms = start_ms

    def __call__(self) -> int:
        """Return the current time."""
        return self.now_ms

    def advance(self, ms: int) -> None:
        """Move the clock forward by ``ms``."""
        self.now_ms += ms
