"""Test the scripted model that lets the PoC run without an LLM."""

import json
import os
from unittest.mock import patch

import pytest
from google.adk.models.llm_request import LlmRequest
from google.genai import types

from agent.model_provider import (
    OpenRouterModelProvider,
    ScriptedModelProvider,
    delegate_to,
    last_user_text,
    model_provider_from_env,
)
from invoice_specialist.agent import scripted_extraction


def _request(text: str) -> LlmRequest:
    """Return an LLM request whose last user turn is ``text``."""
    return LlmRequest(contents=[types.Content(role="user", parts=[types.Part(text=text)])])


@pytest.mark.anyio
async def test_scripted_llm_yields_the_script_answer_once() -> None:
    """The scripted model yields exactly one complete response from its script."""
    llm = ScriptedModelProvider(delegate_to("invoice_specialist")).create()

    responses = [r async for r in llm.generate_content_async(_request("hi"))]

    assert len(responses) == 1
    call = responses[0].content.parts[0].function_call
    assert (call.name, call.args) == ("transfer_to_agent", {"agent_name": "invoice_specialist"})


@pytest.mark.parametrize(
    ("value", "kind"),
    [("scripted", ScriptedModelProvider), ("openrouter", OpenRouterModelProvider)],
)
def test_poc_model_selects_the_provider(value: str, kind: type) -> None:
    """``POC_MODEL`` picks the provider."""
    with patch.dict(os.environ, {"POC_MODEL": value}):
        assert isinstance(model_provider_from_env(delegate_to("x")), kind)


def test_unknown_poc_model_is_refused() -> None:
    """An unknown ``POC_MODEL`` is an error, not a silent default."""
    with patch.dict(os.environ, {"POC_MODEL": "gpt"}), pytest.raises(RuntimeError):
        model_provider_from_env(delegate_to("x"))


def test_scripted_extraction_finds_number_and_total() -> None:
    """The specialist's script finds the invoice number and total and leaves the rest null."""
    answer = scripted_extraction(_request("Acme invoice INV-2026-7, Total: 120.50 EUR"))

    fields = json.loads(answer.parts[0].text)
    assert fields["invoice_number"] == "INV-2026-7"
    assert fields["total"] == "120.50"
    assert fields["vendor"] is None


def test_last_user_text_skips_model_turns() -> None:
    """Only the latest user turn counts."""
    request = LlmRequest(
        contents=[
            types.Content(role="user", parts=[types.Part(text="first")]),
            types.Content(role="model", parts=[types.Part(text="answer")]),
            types.Content(role="user", parts=[types.Part(text="second")]),
        ]
    )

    assert last_user_text(request) == "second"
    assert last_user_text(LlmRequest()) == ""
