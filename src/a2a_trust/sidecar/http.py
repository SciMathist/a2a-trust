"""Shared Starlette helpers for the two sidecar listeners."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .node import MAX_BODY_BYTES, Refused, Reply

Handler = Callable[[Request], Awaitable[Response]]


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
    """Wrap ``handler`` so that ``Refused`` becomes a JSON error response."""

    async def wrapped(request: Request) -> Response:
        """Run the handler and map a refusal to its status."""
        try:
            return await handler(request)
        except Refused as exc:
            return JSONResponse({"error": exc.reason}, exc.status)

    return wrapped
