"""Run every PoC test with the scripted model, so no test needs an API key or an LLM."""

import os

import pytest

os.environ["POC_MODEL"] = "scripted"


@pytest.fixture
def anyio_backend() -> str:
    """Run the async PoC tests on asyncio only."""
    return "asyncio"
