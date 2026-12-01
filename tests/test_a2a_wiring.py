import unittest
from unittest.mock import patch

from google.adk.agents.remote_a2a_agent import AGENT_CARD_WELL_KNOWN_PATH
from google.adk.models.lite_llm import LiteLlm

from agent.agent import build_agent
from agent.model_provider import OPENROUTER_FREE_MODEL


class StubModelProvider:
    def create(self) -> LiteLlm:
        return LiteLlm(model=OPENROUTER_FREE_MODEL, api_key="test-key")


class AgentA2AWiringTests(unittest.TestCase):
    def test_build_agent_registers_invoice_specialist_as_remote_sub_agent(self) -> None:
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
        self.assertEqual(
            agent_factory.call_args.kwargs["sub_agents"],
            [remote_agent_factory.return_value],
        )


if __name__ == "__main__":
    unittest.main()
