"""Define the plain agent: an ordinary A2A agent that does not use a2a-trust."""

from google.adk.agents.llm_agent import Agent
from google.adk.models.llm_request import LlmRequest
from google.genai import types

from agent.model_provider import model_provider_from_env


def scripted_reply(llm_request: LlmRequest) -> types.Content:
    """Answer every request with the same text, without an LLM."""
    return types.Content(role="model", parts=[types.Part(text="plain agent: no trust layer")])


root_agent = Agent(
    model=model_provider_from_env(scripted_reply).create(),
    name="plain_agent",
    description="An ordinary A2A agent with no sidecar.",
    instruction="Answer briefly.",
)
