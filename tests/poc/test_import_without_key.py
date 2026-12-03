"""Test that the PoC apps load with the scripted model and no OpenRouter key."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_apps_import_with_the_scripted_model_and_no_key() -> None:
    """With ``POC_MODEL=scripted`` and an empty key, both A2A apps import."""
    env = {**os.environ, "POC_MODEL": "scripted", "OPENROUTER_API_KEY": ""}
    code = "import agent.server, invoice_specialist.server"

    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT / "poc",
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, result.stderr[-2000:]
