"""Serve the root agent over A2A as an ASGI app."""

import os

from google.adk.a2a.utils.agent_to_a2a import to_a2a

from .agent import root_agent

app = to_a2a(
    root_agent,
    host=os.getenv("MAIN_AGENT_A2A_HOST", "localhost"),
    port=int(os.getenv("MAIN_AGENT_A2A_PORT", "8000")),
    protocol=os.getenv("MAIN_AGENT_A2A_PROTOCOL", "http"),
)
