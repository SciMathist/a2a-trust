"""Model providers that create the LLM used by the proof-of-concept agents."""

import os
from pathlib import Path
from typing import Protocol

from dotenv import load_dotenv
from google.adk.models.base_llm import BaseLlm
from google.adk.models.lite_llm import LiteLlm

OPENROUTER_FREE_MODEL = "openrouter/openrouter/free"
OPENROUTER_API_KEY_ENV = "OPENROUTER_API_KEY"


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
