"""Test parsing and formatting of ANSNames."""

import pytest

from a2a_trust.identity.names import ANSName, InvalidANSNameError


def test_parses_the_ans2_example() -> None:
    """The ANS-2 spec example parses into its parts."""
    name = ANSName.parse("ans://v1.0.0.sentiment-analyzer.example.com")

    assert name == ANSName(1, 0, 0, "sentiment-analyzer.example.com")
    assert name.version == "1.0.0"


@pytest.mark.parametrize(
    "text",
    [
        "ans://v1.0.0.invoice.agents.example",
        "ans://v0.0.0.a.b",
        "ans://v12.345.6789.xn--bcher-kva.example",
        "ans://v1.2.3.123abc.agents.example",
    ],
)
def test_round_trips(text: str) -> None:
    """Formatting a parsed name gives back the same string."""
    assert str(ANSName.parse(text)) == text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ans://",
        "http://v1.0.0.agents.example",
        "ANS://v1.0.0.agents.example",
        "ans://1.0.0.agents.example",
        "ans://v1.0.agents.example",
        "ans://v01.0.0.agents.example",
        "ans://v1.00.0.agents.example",
        "ans://v-1.0.0.agents.example",
        "ans://v1234567890.0.0.agents.example",
        "ans://v1.0.0.localhost",
        "ans://v1.0.0.Agents.Example",
        "ans://v1.0.0.agents..example",
        "ans://v1.0.0.-agents.example",
        "ans://v1.0.0.agents-.example",
        "ans://v1.0.0.agents.example.",
        "ans://v1.0.0.agents_x.example",
        "ans://v1.0.0.agents.example/path",
        "ans://v1.0.0.agents.example:443",
        "ans://v1.0.0.10.0.0.1",
        "ans://v1.0.0.ägents.example",
        "ans://v1.0.0.agents.example\n",
        "ans://v1.0.0." + "a" * 64 + ".example",
        "ans://v1.0.0." + ".".join(["a" * 63] * 4) + ".example",
    ],
)
def test_rejects_malformed_names(text: str) -> None:
    """Each malformed or non-canonical form is rejected."""
    with pytest.raises(InvalidANSNameError):
        ANSName.parse(text)


def test_rejects_negative_version_in_constructor() -> None:
    """Direct construction applies the same rules as parsing."""
    with pytest.raises(InvalidANSNameError):
        ANSName(1, -1, 0, "agents.example")


def test_rejects_invalid_host_in_constructor() -> None:
    """Direct construction rejects a host that parsing would reject."""
    with pytest.raises(InvalidANSNameError):
        ANSName(1, 0, 0, "Agents.Example")
