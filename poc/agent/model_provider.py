"""Model providers that create the LLM used by the proof-of-concept agents."""

import os
from collections.abc import AsyncGenerator, Callable
from pathlib import Path
from typing import Protocol

from dotenv import load_dotenv
from google.adk.models.base_llm import BaseLlm
from google.adk.models.lite_llm import LiteLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types

OPENROUTER_FREE_MODEL = "openrouter/openrouter/free"
OPENROUTER_API_KEY_ENV = "OPENROUTER_API_KEY"
POC_MODEL_ENV = "POC_MODEL"
"""``openrouter`` (default) or ``scripted``."""

Script = Callable[[LlmRequest], types.Content]
"""Turn an LLM request into the model's fixed answer."""


class ModelProvider(Protocol):
    """Strategy that creates the LLM an agent uses."""

    def create(self) -> BaseLlm:
        """Create a new LLM instance."""
        ...


class OpenRouterModelProvider:
    """Create a LiteLLM model on the OpenRouter free tier."""

    def __init__(self, env_file: Path | None = None) -> None:
        """Store the ``.env`` path; default to the ``.env`` beside this module."""
        self._env_file = env_file or Path(__file__).with_name(".env")

    def create(self) -> BaseLlm:
        """Load the API key and create the model.

        Raises:
            RuntimeError: If ``OPENROUTER_API_KEY`` is not set or is empty.
        """
        load_dotenv(self._env_file, override=False)
        api_key = os.getenv(OPENROUTER_API_KEY_ENV, "").strip()
        if not api_key:
            raise RuntimeError(
                f"{OPENROUTER_API_KEY_ENV} must be set in the environment or agent/.env"
            )

        return LiteLlm(model=OPENROUTER_FREE_MODEL, api_key=api_key)


class ScriptedLlm(BaseLlm):
    """An LLM stand-in that answers every turn with ``script``; it makes no network calls."""

    script: Script

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        """Yield the scripted answer as one complete response."""
        yield LlmResponse(content=self.script(llm_request), turn_complete=True)


class ScriptedModelProvider:
    """Create a ``ScriptedLlm``, for tests and demo runs without an API key."""

    def __init__(self, script: Script) -> None:
        """Answer every turn with ``script``."""
        self._script = script

    def create(self) -> BaseLlm:
        """Create the scripted model."""
        return ScriptedLlm(model="scripted", script=self._script)


def model_provider_from_env(script: Script) -> ModelProvider:
    """Return the provider named by ``POC_MODEL``; ``script`` is used for ``scripted``.

    Raises:
        RuntimeError: If ``POC_MODEL`` names an unknown provider.
    """
    choice = os.getenv(POC_MODEL_ENV, "openrouter").strip().lower()
    if choice == "openrouter":
        return OpenRouterModelProvider()
    if choice == "scripted":
        return ScriptedModelProvider(script)
    raise RuntimeError(f"{POC_MODEL_ENV} must be 'openrouter' or 'scripted'")


def delegate_to(agent_name: str) -> Script:
    """Return a script that always transfers the turn to ``agent_name``."""

    def script(llm_request: LlmRequest) -> types.Content:
        """Ask ADK to transfer to the sub-agent."""
        call = types.FunctionCall(name="transfer_to_agent", args={"agent_name": agent_name})
        return types.Content(role="model", parts=[types.Part(function_call=call)])

    return script


def last_user_text(llm_request: LlmRequest) -> str:
    """Return the text of the latest user turn in ``llm_request``, or an empty string."""
    for content in reversed(llm_request.contents):
        if content.role == "user":
            texts = [part.text for part in content.parts or [] if part.text]
            if texts:
                return "\n".join(texts)
    return ""
