"""The public listener: the address peers use to reach this agent.

Routes:

| Method | Path | Use |
| --- | --- | --- |
| GET | ``/.well-known/agent-card.json`` | The agent's card, declaring the extension |
| GET | ``/a2a-trust/cert.pem`` | The identity certificate chain |
| POST | ``/a2a-trust/ledger`` | Ack-only receipts from peers |
| POST | ``/`` | A2A JSON-RPC requests from peers, checked before the agent sees them |
"""

from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from a2a_trust.extension import EXTENSIONS_HEADER
from a2a_trust.ledger.codec import HEADER_NAME

from .http import read_body, refusing, to_response
from .node import VERSION_HEADER, Node
from .peers import CARD_PATH

CERT_PATH = "/a2a-trust/cert.pem"
LEDGER_PATH = "/a2a-trust/ledger"


def create_public_app(node: Node) -> Starlette:
    """Return the public ASGI app for ``node``."""

    async def card(request: Request) -> Response:
        """Serve the published card."""
        return JSONResponse(await node.card())

    async def cert(request: Request) -> Response:
        """Serve the identity certificate chain."""
        return Response(node.certificate(), media_type="application/x-pem-file")

    async def ledger(request: Request) -> Response:
        """Accept an ack-only receipt."""
        await node.ledger_receipt(request.headers.get(HEADER_NAME), await read_body(request))
        return Response(status_code=204)

    async def inbound(request: Request) -> Response:
        """Check, log and forward a peer request."""
        reply = await node.inbound(
            request.headers.get(HEADER_NAME),
            request.headers.getlist(EXTENSIONS_HEADER),
            await read_body(request),
            request.headers.get(VERSION_HEADER),
        )
        return to_response(reply)

    return Starlette(
        routes=[
            Route(CARD_PATH, refusing(card), methods=["GET"]),
            Route(CERT_PATH, refusing(cert), methods=["GET"]),
            Route(LEDGER_PATH, refusing(ledger), methods=["POST"]),
            Route("/", refusing(inbound), methods=["POST"]),
        ]
    )
