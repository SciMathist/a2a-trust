"""The local listener: the agent's only way to reach peers. It binds to 127.0.0.1 only.

Routes:

| Method | Path | Use |
| --- | --- | --- |
| GET | ``/peers/{host}/.well-known/agent-card.json`` | A verified peer's card, pointing here |
| POST | ``/peers/{host}`` | Send an A2A JSON-RPC request to that peer |

Only peers named in the config are reachable, so the listener is not an open proxy.
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .http import read_body, refusing, to_response
from .node import ACK_POLICY_HEADER, Node


def create_local_app(node: Node) -> Starlette:
    """Return the local ASGI app for ``node``."""

    async def peer_card(request: Request) -> Response:
        """Serve a verified peer's card."""
        return JSONResponse(await node.peer_card(request.path_params["host"]))

    async def outbound(request: Request) -> Response:
        """Send the agent's request to a peer and return the checked reply."""
        immediate = request.headers.get(ACK_POLICY_HEADER, "").lower() == "immediate"
        reply = await node.outbound(
            request.path_params["host"], await read_body(request), immediate
        )
        return to_response(reply)

    return Starlette(
        routes=[
            Route(
                "/peers/{host}/.well-known/agent-card.json",
                refusing(peer_card),
                methods=["GET"],
            ),
            Route("/peers/{host}", refusing(outbound), methods=["POST"]),
            Route("/peers/{host}/", refusing(outbound), methods=["POST"]),
        ]
    )
