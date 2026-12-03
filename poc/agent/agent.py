"""Build the root agent that delegates invoice extraction to a remote A2A specialist."""

import os

from google.adk.agents.llm_agent import Agent
from google.adk.agents.remote_a2a_agent import (
    AGENT_CARD_WELL_KNOWN_PATH,
    RemoteA2aAgent,
)

from .model_provider import ModelProvider, delegate_to, model_provider_from_env


def build_agent(
    model_provider: ModelProvider,
    invoice_specialist_card_url: str | None = None,
) -> Agent:
    """Build the root agent with the invoice specialist as a remote A2A sub-agent.

    Args:
        model_provider: Creates the LLM for the root agent.
        invoice_specialist_card_url: Agent card URL of the specialist. When ``None``, read
            ``INVOICE_SPECIALIST_AGENT_CARD_URL`` or fall back to ``localhost:8001``.
    """
    specialist_card_url = invoice_specialist_card_url
    if specialist_card_url is None:
        specialist_card_url = os.getenv(
            "INVOICE_SPECIALIST_AGENT_CARD_URL",
            f"http://localhost:8001{AGENT_CARD_WELL_KNOWN_PATH}",
        )

    invoice_specialist = RemoteA2aAgent(
        name="invoice_specialist",
        description="Extracts key fields from invoice text.",
        agent_card=specialist_card_url,
    )

    return Agent(
        model=model_provider.create(),
        name="root_agent",
        description="Coordinates user requests and delegates invoice extraction.",
        instruction=(
            "Help the user with their request. For invoice extraction, delegate "
            "to invoice_specialist. Do not invent invoice values that are missing."
        ),
        sub_agents=[invoice_specialist],
    )


root_agent = build_agent(model_provider_from_env(delegate_to("invoice_specialist")))
