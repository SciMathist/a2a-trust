import unittest

from google.adk.agents.remote_a2a_agent import AGENT_CARD_WELL_KNOWN_PATH
from starlette.testclient import TestClient

from agent.server import app as main_app
from invoice_specialist.server import app as specialist_app


class A2AAppTests(unittest.TestCase):
    def test_main_agent_serves_its_agent_card(self) -> None:
        with TestClient(main_app) as client:
            response = client.get(AGENT_CARD_WELL_KNOWN_PATH)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "root_agent")

    def test_specialist_serves_its_agent_card(self) -> None:
        with TestClient(specialist_app) as client:
            response = client.get(AGENT_CARD_WELL_KNOWN_PATH)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "invoice_specialist")


if __name__ == "__main__":
    unittest.main()
