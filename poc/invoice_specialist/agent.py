"""Define the invoice specialist agent, which extracts fields from invoice text."""

from google.adk.agents.llm_agent import Agent

from agent.model_provider import OpenRouterModelProvider

root_agent = Agent(
    model=OpenRouterModelProvider().create(),
    name="invoice_specialist",
    description="Extracts key fields from invoice text.",
    instruction=(
        "Extract invoice details from the text provided by the user. Return "
        "vendor, invoice_number, invoice_date, due_date, currency, subtotal, "
        "tax, and total. Use null when a field is not present. Do not guess."
    ),
)
