"""Define the invoice specialist agent, which extracts fields from invoice text."""

import json
import re

from google.adk.agents.llm_agent import Agent
from google.adk.models.llm_request import LlmRequest
from google.genai import types

from agent.model_provider import last_user_text, model_provider_from_env

FIELDS = (
    "vendor",
    "invoice_number",
    "invoice_date",
    "due_date",
    "currency",
    "subtotal",
    "tax",
    "total",
)
_PATTERNS = {
    "invoice_number": r"\b(INV-[A-Za-z0-9-]+)",
    "total": r"(?i)\btotal\b\D{0,10}([0-9]+(?:\.[0-9]+)?)",
}


def scripted_extraction(llm_request: LlmRequest) -> types.Content:
    """Answer like the specialist without an LLM: find a few fields with fixed patterns."""
    text = last_user_text(llm_request)
    found: dict[str, str | None] = dict.fromkeys(FIELDS)
    for name, pattern in _PATTERNS.items():
        match = re.search(pattern, text)
        found[name] = match.group(1) if match else None
    return types.Content(role="model", parts=[types.Part(text=json.dumps(found))])


root_agent = Agent(
    model=model_provider_from_env(scripted_extraction).create(),
    name="invoice_specialist",
    description="Extracts key fields from invoice text.",
    instruction=(
        "Extract invoice details from the text provided by the user. Return "
        "vendor, invoice_number, invoice_date, due_date, currency, subtotal, "
        "tax, and total. Use null when a field is not present. Do not guess."
    ),
)
