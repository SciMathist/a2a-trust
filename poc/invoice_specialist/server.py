"""Serve the invoice specialist over A2A as an ASGI app."""

import os

from google.adk.a2a.utils.agent_to_a2a import to_a2a

from .agent import root_agent

app = to_a2a(
    root_agent,
    host=os.getenv("INVOICE_SPECIALIST_A2A_HOST", "localhost"),
    port=int(os.getenv("INVOICE_SPECIALIST_A2A_PORT", "8001")),
    protocol=os.getenv("INVOICE_SPECIALIST_A2A_PROTOCOL", "http"),
)
