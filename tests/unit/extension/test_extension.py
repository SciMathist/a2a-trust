"""Test declaring, reading and checking the a2a-trust extension."""

from typing import Any

import pytest

from a2a_trust.extension import (
    EXTENSION_URI,
    ExtensionError,
    TrustParams,
    check_url,
    declare,
    is_activated,
    jsonrpc_url,
    read_params,
)
from a2a_trust.identity.names import ANSName

PARAMS = TrustParams(
    ANSName.parse("ans://v1.0.0.invoice.agents.example"),
    "agent-1",
    "http://localhost:9101/a2a-trust/cert.pem",
    "http://localhost:9101/a2a-trust/ledger",
)
AGENT_CARD: dict[str, Any] = {
    "name": "invoice",
    "capabilities": {"streaming": True, "extensions": [{"uri": "urn:other"}]},
    "supportedInterfaces": [
        {"url": "http://localhost:8001", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
    ],
}


def _declared() -> dict[str, Any]:
    """Return the agent card as the sidecar publishes it."""
    return declare(AGENT_CARD, PARAMS, "https://invoice.example.org")


def test_declared_card_round_trips() -> None:
    """A card the sidecar publishes reads back to the same parameters."""
    assert read_params(_declared()) == PARAMS


def test_declare_rewrites_the_endpoint_and_turns_off_streaming() -> None:
    """The published card points at the sidecar and keeps other extensions."""
    card = _declared()

    assert jsonrpc_url(card) == "https://invoice.example.org"
    assert card["capabilities"]["streaming"] is False
    assert card["capabilities"]["extensions"][0] == {"uri": "urn:other"}
    assert AGENT_CARD["supportedInterfaces"][0]["url"] == "http://localhost:8001"


def test_declare_replaces_an_old_declaration() -> None:
    """Declaring twice leaves one a2a-trust entry."""
    card = declare(_declared(), PARAMS, "https://invoice.example.org")

    uris = [e["uri"] for e in card["capabilities"]["extensions"]]
    assert uris.count(EXTENSION_URI) == 1


def _with_entry(**changes: Any) -> dict[str, Any]:
    """Return a published card whose a2a-trust entry has ``changes`` applied."""
    card = _declared()
    entry = card["capabilities"]["extensions"][1]
    entry.update(changes)
    return card


@pytest.mark.parametrize(
    "card",
    [
        None,
        {"capabilities": []},
        {"capabilities": {"extensions": "x"}},
        {"capabilities": {"extensions": [{"uri": "urn:other"}]}},
        _with_entry(required=False),
        _with_entry(params={**PARAMS.to_json(), "extra": "x"}),
        _with_entry(params={**PARAMS.to_json(), "ansName": "invoice.agents.example"}),
        _with_entry(params={**PARAMS.to_json(), "agentId": "bad id"}),
        _with_entry(params={**PARAMS.to_json(), "certUrl": "file:///etc/passwd"}),
        _with_entry(params={**PARAMS.to_json(), "ledgerUrl": 5}),
    ],
)
def test_bad_cards_are_refused(card: object) -> None:
    """Every malformed or incomplete declaration raises ``ExtensionError``."""
    with pytest.raises(ExtensionError):
        read_params(card)


def test_two_declarations_are_refused() -> None:
    """A card may not declare the extension twice with different parameters."""
    card = _declared()
    card["capabilities"]["extensions"].append(card["capabilities"]["extensions"][1])

    with pytest.raises(ExtensionError):
        read_params(card)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "localhost:80",
        "ftp://a.example",
        "http://",
        "http://u:p@a.example",
        "http://a.example#x",
        "http://a.example:99999",
        "http://a.example/" + "x" * 2048,
    ],
)
def test_bad_urls_are_refused(url: str) -> None:
    """Only absolute http(s) URLs with a host, no credentials and no fragment pass."""
    with pytest.raises(ExtensionError):
        check_url(url)


def test_card_without_jsonrpc_interface_is_refused() -> None:
    """A peer card must offer a JSON-RPC interface."""
    card = {"supportedInterfaces": [{"url": "http://a.example", "protocolBinding": "GRPC"}]}

    with pytest.raises(ExtensionError):
        jsonrpc_url(card)


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([EXTENSION_URI], True),
        ([f"urn:other, {EXTENSION_URI}"], True),
        (["urn:other", EXTENSION_URI], True),
        ([], False),
        ([EXTENSION_URI + "x"], False),
    ],
)
def test_activation_header(values: list[str], expected: bool) -> None:
    """The extension is active only when its exact URI is listed."""
    assert is_activated(values) is expected
