import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent.model_provider import OPENROUTER_FREE_MODEL, OpenRouterModelProvider


class OpenRouterModelProviderTests(unittest.TestCase):
    def test_creates_adk_litellm_with_openrouter_free_model(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            env_file = Path(directory) / ".env"
            env_file.write_text("OPENROUTER_API_KEY=test-key\n", encoding="utf-8")

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("OPENROUTER_API_KEY", None)
                with patch("agent.model_provider.LiteLlm") as lite_llm:
                    OpenRouterModelProvider(env_file).create()
                self.assertEqual(os.environ.get("OPENROUTER_API_KEY"), "test-key")

            lite_llm.assert_called_once_with(
                model=OPENROUTER_FREE_MODEL,
                api_key="test-key",
            )

    def test_raises_when_openrouter_key_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            env_file = Path(directory) / ".env"
            env_file.write_text("", encoding="utf-8")

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("OPENROUTER_API_KEY", None)
                with self.assertRaisesRegex(RuntimeError, "OPENROUTER_API_KEY"):
                    OpenRouterModelProvider(env_file).create()


if __name__ == "__main__":
    unittest.main()
