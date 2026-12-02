"""Ledger timing settings, in whole milliseconds.

The defaults are the recommendations in TODO.md, which are guesses, not measurements.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LedgerSettings:
    """Tunable timing for sealing, receipts and resends."""

    n_seal: int = 64
    """Seal a block after this many open entries."""
    t_seal_ms: int = 5_000
    """Or seal once the oldest open entry is this old."""
    ack_delay_ms: int = 500
    """Wait this long for a real message to carry a receipt before an ack-only."""
    reorder_window_ms: int = 1_000
    """A gap may stay open this long before the receiver must report it."""
    resend_interval_ms: int = 5_000
    """Resend an unacked message this often."""
    ack_deadline_ms: int = 120_000
    """Give up on an unacked message after this long."""

    def __post_init__(self) -> None:
        """Require positive values and a deadline longer than the resend interval.

        Raises:
            ValueError: If a value is out of range.
        """
        values = (
            self.n_seal,
            self.t_seal_ms,
            self.ack_delay_ms,
            self.reorder_window_ms,
            self.resend_interval_ms,
            self.ack_deadline_ms,
        )
        if any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in values):
            raise ValueError("settings must be positive integers")
        if self.ack_deadline_ms <= self.resend_interval_ms:
            raise ValueError("ack_deadline_ms must exceed resend_interval_ms")
