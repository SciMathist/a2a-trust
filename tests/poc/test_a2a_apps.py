"""Test that the PoC A2A apps serve their agent cards."""

from google.adk.agents.remote_a2a_agent import AGENT_CARD_WELL_KNOWN_PATH
from starlette.testclient import TestClient

from agent.server import app as main_app
from invoice_specialist.server import app as specialist_app


def test_main_agent_serves_its_agent_card() -> None:
    """The root agent app serves a card named ``root_agent``."""
    with TestClient(main_app) as client:
        response = client.get(AGENT_CARD_WELL_KNOWN_PATH)

    assert response.status_code == 200
    assert response.json()["name"] == "root_agent"


def test_specialist_serves_its_agent_card() -> None:
    """The specialist app serves a card named ``invoice_specialist``."""
    with TestClient(specialist_app) as client:
        response = client.get(AGENT_CARD_WELL_KNOWN_PATH)

    assert response.status_code == 200
    assert response.json()["name"] == "invoice_specialist"
