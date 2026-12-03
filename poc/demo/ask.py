"""Send a message to an A2A agent over JSON-RPC and return the text of its answer."""

from __future__ import annotations

import uuid
from typing import Any

import httpx

A2A_VERSION = "1.0"
ASK_TIMEOUT_S = 300.0


class AskError(Exception):
    """The agent could not be reached or answered with an error."""


def ask(url: str, text: str, http: httpx.Client | None = None) -> str:
    """Send ``text`` to the agent at ``url``; return the last text part of its answer.

    Raises:
        AskError: If the call fails or the agent returns a JSON-RPC error.
    """
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": str(uuid.uuid4()),
                "contextId": str(uuid.uuid4()),
                "role": "ROLE_USER",
                "parts": [{"text": text}],
            }
        },
    }
    client = http or httpx.Client(timeout=ASK_TIMEOUT_S)
    try:
        response = client.post(url, json=request, headers={"A2A-Version": A2A_VERSION})
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise AskError(f"cannot reach the agent: {exc}") from None
    finally:
        if http is None:
            client.close()
    if "error" in body:
        raise AskError(f"the agent answered with an error: {body['error'].get('message')}")
    texts = list(_texts(body.get("result")))
    if not texts:
        raise AskError("the agent's answer has no text")
    return texts[-1]


def _texts(value: Any) -> Any:
    """Yield every ``text`` string inside a JSON value, in document order."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "text" and isinstance(item, str):
                yield item
            else:
                yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)
