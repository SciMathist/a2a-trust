"""The local listener: the agent's only way to reach peers. It binds to 127.0.0.1 only.

Routes:

| Method | Path | Use |
| --- | --- | --- |
| GET | ``/peers/{host}/.well-known/agent-card.json`` | A verified peer's card, pointing here |
| POST | ``/peers/{host}`` | Send an A2A JSON-RPC request to that peer |

A refused request gets a JSON-RPC error (code -32050) with the reason, so the
agent sees why. ``data.code`` is a stable code, such as ``receipt_undelivered``.

Only peers named in the config are reachable, so the listener is not an open proxy.
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .http import jsonrpc_error, read_body, refusing, request_id, to_response
from .node import ACK_POLICY_HEADER, VERSION_HEADER, Node, Refused


def create_local_app(node: Node) -> Starlette:
    """Return the local ASGI app for ``node``."""

    async def peer_card(request: Request) -> Response:
        """Serve a verified peer's card."""
        return JSONResponse(await node.peer_card(request.path_params["host"]))

    async def outbound(request: Request) -> Response:
        """Send the agent's request to a peer; return the checked reply or a JSON-RPC error."""
        immediate = request.headers.get(ACK_POLICY_HEADER, "").lower() == "immediate"
        try:
            body = await read_body(request)
        except Refused as exc:
            return jsonrpc_error(None, exc)
        try:
            reply = await node.outbound(
                request.path_params["host"], body, immediate, request.headers.get(VERSION_HEADER)
            )
        except Refused as exc:
            return jsonrpc_error(request_id(body), exc)
        return to_response(reply)

    return Starlette(
        routes=[
            Route(
                "/peers/{host}/.well-known/agent-card.json",
                refusing(peer_card),
                methods=["GET"],
            ),
            Route("/peers/{host}", outbound, methods=["POST"]),
            Route("/peers/{host}/", outbound, methods=["POST"]),
        ]
    )
