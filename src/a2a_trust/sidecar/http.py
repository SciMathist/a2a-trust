"""Shared Starlette helpers for the two sidecar listeners."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .node import MAX_BODY_BYTES, Refused, Reply

Handler = Callable[[Request], Awaitable[Response]]
TRUST_ERROR_CODE = -32050
"""JSON-RPC error code for every a2a-trust refusal; in the implementation-defined range."""


async def read_body(request: Request, limit: int = MAX_BODY_BYTES) -> bytes:
    """Read the request body, refusing more than ``limit`` bytes.

    Raises:
        Refused: If the body is too large.
    """
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise Refused(413, "body too large")
    return bytes(body)


def to_response(reply: Reply) -> Response:
    """Turn a node ``Reply`` into a Starlette response."""
    return Response(reply.body, reply.status, headers=dict(reply.headers))


def refusing(handler: Handler) -> Handler:
    """Wrap ``handler`` so that ``Refused`` becomes a JSON error response with its status."""

    async def wrapped(request: Request) -> Response:
        """Run the handler and map a refusal to its status."""
        try:
            return await handler(request)
        except Refused as exc:
            return JSONResponse({"error": exc.reason, "code": exc.code}, exc.status)

    return wrapped


def jsonrpc_error(request_id: object, refused: Refused) -> Response:
    """Return a refusal as a JSON-RPC error, which A2A clients show to the agent.

    The HTTP status is 200, as JSON-RPC over HTTP expects; ``data`` keeps the
    refusal code and the HTTP status the sidecar would otherwise use.
    """
    error = {
        "code": TRUST_ERROR_CODE,
        "message": refused.reason,
        "data": {"code": refused.code, "status": refused.status},
    }
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error})


def request_id(body: bytes) -> object:
    """Return the JSON-RPC ``id`` of a request body, or None if it has no usable id."""
    try:
        value = json.loads(body).get("id")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str | int) and not isinstance(value, bool) else None
