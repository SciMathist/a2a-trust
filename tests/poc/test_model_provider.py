"""Test the OpenRouter model provider of the PoC."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from agent.model_provider import OPENROUTER_FREE_MODEL, OpenRouterModelProvider


def test_creates_adk_litellm_with_openrouter_free_model(tmp_path: Path) -> None:
    """The provider loads the key from ``.env`` and passes it to LiteLlm."""
    env_file = tmp_path / ".env"
    env_file.write_text("OPENROUTER_API_KEY=test-key\n", encoding="utf-8")

    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("OPENROUTER_API_KEY", None)
        with patch("agent.model_provider.LiteLlm") as lite_llm:
            OpenRouterModelProvider(env_file).create()
        assert os.environ.get("OPENROUTER_API_KEY") == "test-key"

    lite_llm.assert_called_once_with(model=OPENROUTER_FREE_MODEL, api_key="test-key")


def test_raises_when_openrouter_key_is_missing(tmp_path: Path) -> None:
    """The provider raises when no key is set in the environment or ``.env``."""
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")

    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("OPENROUTER_API_KEY", None)
        with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
            OpenRouterModelProvider(env_file).create()
