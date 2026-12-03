"""Declare, read and check the a2a-trust A2A extension in agent cards and requests.

This module works on plain JSON values. It does no network I/O and imports no A2A SDK.
Every card it reads comes from a peer, so it is parsed strictly.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from a2a_trust.identity.names import ANSName, InvalidANSNameError

EXTENSION_URI = "https://scimathist.github.io/a2a-trust/ext/v1"
EXTENSIONS_HEADER = "A2A-Extensions"
JSONRPC = "JSONRPC"
MAX_URL_LENGTH = 2048
MAX_EXTENSIONS = 32
MAX_INTERFACES = 16
_AGENT_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}", re.ASCII)
_PARAM_KEYS = frozenset({"ansName", "agentId", "certUrl", "ledgerUrl"})


class ExtensionError(ValueError):
    """Raised when a card or a value does not follow the a2a-trust extension."""


@dataclass(frozen=True)
class TrustParams:
    """The parameters an agent publishes in its card for the a2a-trust extension."""

    ans_name: ANSName
    agent_id: str
    cert_url: str
    ledger_url: str

    def __post_init__(self) -> None:
        """Validate the agent ID and both URLs.

        Raises:
            ExtensionError: If a value is malformed.
        """
        if not _AGENT_ID_RE.fullmatch(self.agent_id):
            raise ExtensionError("agentId is malformed")
        check_url(self.cert_url)
        check_url(self.ledger_url)

    def to_json(self) -> dict[str, str]:
        """Return the parameters as the card's ``params`` object."""
        return {
            "ansName": str(self.ans_name),
            "agentId": self.agent_id,
            "certUrl": self.cert_url,
            "ledgerUrl": self.ledger_url,
        }


def check_url(url: object) -> str:
    """Return ``url`` if it is an absolute http or https URL with a host and no credentials.

    Raises:
        ExtensionError: If it is not.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ExtensionError("URL is missing or too long")
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError as exc:
        raise ExtensionError("URL is malformed") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ExtensionError("URL must be http or https with a host")
    if parts.username is not None or parts.fragment:
        raise ExtensionError("URL must not carry credentials or a fragment")
    return url


def declare(card: Mapping[str, Any], params: TrustParams, public_url: str) -> dict[str, Any]:
    """Return a copy of the agent's own card that declares the extension and the sidecar URL.

    The copy requires the extension, turns streaming off, and points every
    interface at ``public_url``.
    """
    out = copy.deepcopy(dict(card))
    capabilities = dict(out.get("capabilities") or {})
    others = [
        e
        for e in capabilities.get("extensions") or []
        if not (isinstance(e, Mapping) and e.get("uri") == EXTENSION_URI)
    ]
    entry = {
        "uri": EXTENSION_URI,
        "description": "Signed envelopes and a tamper-evident audit ledger.",
        "required": True,
        "params": params.to_json(),
    }
    capabilities["extensions"] = [*others, entry]
    capabilities["streaming"] = False
    out["capabilities"] = capabilities
    out["supportedInterfaces"] = [
        {**dict(i), "url": public_url} for i in out.get("supportedInterfaces") or []
    ]
    if "url" in out:
        out["url"] = public_url
    return out


def read_params(card: object) -> TrustParams:
    """Return the a2a-trust parameters of an untrusted peer card.

    Raises:
        ExtensionError: If the card does not declare the extension exactly once, as
            required, with exactly the expected parameters.
    """
    capabilities = _mapping(_mapping(card, "card").get("capabilities"), "capabilities")
    extensions = capabilities.get("extensions")
    if not isinstance(extensions, list) or len(extensions) > MAX_EXTENSIONS:
        raise ExtensionError("extensions must be a short list")
    ours = [e for e in extensions if isinstance(e, Mapping) and e.get("uri") == EXTENSION_URI]
    if len(ours) != 1:
        raise ExtensionError("card must declare the a2a-trust extension exactly once")
    if ours[0].get("required") is not True:
        raise ExtensionError("the a2a-trust extension must be required")
    params = _mapping(ours[0].get("params"), "params")
    if set(params) != _PARAM_KEYS or not all(isinstance(v, str) for v in params.values()):
        raise ExtensionError("params must be exactly ansName, agentId, certUrl, ledgerUrl")
    try:
        ans_name = ANSName.parse(params["ansName"])
    except InvalidANSNameError as exc:
        raise ExtensionError("ansName is malformed") from exc
    return TrustParams(ans_name, params["agentId"], params["certUrl"], params["ledgerUrl"])


def jsonrpc_url(card: object) -> str:
    """Return the URL of the first JSON-RPC interface of an untrusted card.

    Raises:
        ExtensionError: If the card has no valid JSON-RPC interface.
    """
    interfaces = _mapping(card, "card").get("supportedInterfaces")
    if not isinstance(interfaces, list) or len(interfaces) > MAX_INTERFACES:
        raise ExtensionError("supportedInterfaces must be a short list")
    for interface in interfaces:
        if isinstance(interface, Mapping) and interface.get("protocolBinding") == JSONRPC:
            return check_url(interface.get("url"))
    raise ExtensionError("card has no JSON-RPC interface")


def is_activated(header_values: Iterable[str]) -> bool:
    """Return whether the ``A2A-Extensions`` header values activate the extension."""
    return any(
        token.strip() == EXTENSION_URI for value in header_values for token in value.split(",")
    )


def _mapping(value: object, what: str) -> Mapping[str, Any]:
    """Return ``value`` if it is a JSON object, else raise ``ExtensionError`` naming ``what``."""
    if not isinstance(value, Mapping):
        raise ExtensionError(f"{what} must be an object")
    return value
