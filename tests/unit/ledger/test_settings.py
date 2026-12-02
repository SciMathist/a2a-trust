"""Test ledger settings validation."""

import pytest

from a2a_trust.ledger.settings import LedgerSettings


def test_defaults_are_the_todo_recommendations() -> None:
    """The defaults match TODO.md: 64 entries, 5 s seal, 0.5 s ack delay, 120 s deadline."""
    settings = LedgerSettings()

    assert (settings.n_seal, settings.t_seal_ms) == (64, 5_000)
    assert (settings.ack_delay_ms, settings.reorder_window_ms) == (500, 1_000)
    assert (settings.resend_interval_ms, settings.ack_deadline_ms) == (5_000, 120_000)


@pytest.mark.parametrize(
    "changes",
    [{"n_seal": 0}, {"t_seal_ms": -1}, {"ack_delay_ms": True}, {"ack_deadline_ms": 5_000}],
)
def test_rejects_bad_values(changes: dict[str, int]) -> None:
    """Values must be positive integers, and the deadline must exceed the resend interval."""
    with pytest.raises(ValueError):
        LedgerSettings(**changes)
