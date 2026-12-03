"""Serve the plain agent over A2A as an ASGI app, with no sidecar in front."""

import os

from google.adk.a2a.utils.agent_to_a2a import to_a2a

from .agent import root_agent

app = to_a2a(
    root_agent,
    host=os.getenv("PLAIN_AGENT_A2A_HOST", "localhost"),
    port=int(os.getenv("PLAIN_AGENT_A2A_PORT", "8002")),
    protocol="http",
)
