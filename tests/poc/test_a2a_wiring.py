"""Test how the root agent wires the invoice specialist as a remote A2A sub-agent."""

from unittest.mock import patch

from google.adk.agents.remote_a2a_agent import AGENT_CARD_WELL_KNOWN_PATH
from google.adk.models.lite_llm import LiteLlm

from agent.agent import build_agent
from agent.model_provider import OPENROUTER_FREE_MODEL


class StubModelProvider:
    """Model provider that creates a LiteLLM model with a fake key and no network."""

    def create(self) -> LiteLlm:
        """Create the stub model."""
        return LiteLlm(model=OPENROUTER_FREE_MODEL, api_key="test-key")


def test_build_agent_registers_invoice_specialist_as_remote_sub_agent() -> None:
    """``build_agent`` adds one RemoteA2aAgent built from the given card URL."""
    card_url = f"http://localhost:8001{AGENT_CARD_WELL_KNOWN_PATH}"

    with (
        patch("agent.agent.Agent") as agent_factory,
        patch("agent.agent.RemoteA2aAgent") as remote_agent_factory,
    ):
        build_agent(StubModelProvider(), card_url)

    remote_agent_factory.assert_called_once_with(
        name="invoice_specialist",
        description="Extracts key fields from invoice text.",
        agent_card=card_url,
    )
    assert agent_factory.call_args.kwargs["sub_agents"] == [remote_agent_factory.return_value]
