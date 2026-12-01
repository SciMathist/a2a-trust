import os
from pathlib import Path
from typing import Protocol

from dotenv import load_dotenv
from google.adk.models.base_llm import BaseLlm
from google.adk.models.lite_llm import LiteLlm

OPENROUTER_FREE_MODEL = "openrouter/openrouter/free"
OPENROUTER_API_KEY_ENV = "OPENROUTER_API_KEY"


class ModelProvider(Protocol):
    def create(self) -> BaseLlm:
        ...


class OpenRouterModelProvider:
    def __init__(self, env_file: Path | None = None) -> None:
        self._env_file = env_file or Path(__file__).with_name(".env")

    def create(self) -> BaseLlm:
        load_dotenv(self._env_file, override=False)
        api_key = os.getenv(OPENROUTER_API_KEY_ENV, "").strip()
        if not api_key:
            raise RuntimeError(
                f"{OPENROUTER_API_KEY_ENV} must be set in the environment or agent/.env"
            )

        return LiteLlm(model=OPENROUTER_FREE_MODEL, api_key=api_key)
