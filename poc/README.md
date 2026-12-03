# Proof of concept

This folder runs two ADK agents behind a2a-trust sidecars:

- `agent`: the root agent. It delegates invoice extraction to the specialist.
- `invoice_specialist`: extracts fields from invoice text.
- `plain_agent`: an ordinary A2A agent with no sidecar. The scenarios use it.
- `demo`: the command line that sets up, starts and checks everything.

Neither agent has trust code. Each agent reaches the other only through its sidecar.

```
user ─► root agent ─► root sidecar ═══ HTTP or HTTPS ═══► invoice sidecar ─► invoice agent
         :8000         :9102 / :9101                       :9201 / :9202      :8001
```

## Before you start

1. Install Python 3.11 and `uv`.
2. From the repository root, run `uv sync --frozen --extra dev`.
3. To use a real LLM, put your OpenRouter key in `poc/agent/.env`:
   `OPENROUTER_API_KEY=<your key>`. Never commit this file.
4. To try the proxy mode, install Caddy and put it on `PATH`. This is optional.

Run every command from the `poc` folder. The commands are the same on Windows and Linux.

```
cd poc
```

## Run it on one machine

1. Create the identities and the configs: `uv run python -m demo setup`
2. Start all processes: `uv run python -m demo start`
3. Send an invoice: `uv run python -m demo ask "Invoice INV-7 from Acme. Total: 120.50 EUR"`
4. Check both ledgers: `uv run python -m demo audit`
5. Stop all processes: `uv run python -m demo stop`

- To run without an LLM or a key, use `start --scripted`. The agents then give fixed answers.
- Logs go to `.sidecar/poc/run/` in the repository root.
- To start again from nothing, run `uv run python -m demo reset`. Then run `setup`.

## Scenarios

Run one scenario with `uv run python -m demo scenario <name>`. Run all with `scenario all`.

| Name | What it shows | Expected result |
| --- | --- | --- |
| `plain-peer` | The root side asks for the plain agent's card | Refused: the card has no a2a-trust extension |
| `plain-caller` | A plain A2A request goes to the invoice sidecar | Refused: no envelope. The invoice ledger does not change |
| `untrusted-ca` | A rogue server has a correct card, but its certificate comes from an unknown CA | Refused: `untrusted_chain` |
| `tampered-log` | One entry in a copy of the root ledger is changed | The audit finds the change |
| `forked-log` | The root ledger is rewritten without its first message and signed again with the real key | The audit finds it through the pins that the invoice side holds |
| `revoked` | The invoice agent is revoked in the mock ANS | Refused after the next status check (5 s) |

- `revoked` cannot be undone. After it, run `reset` and `setup`.
- `tampered-log` and `forked-log` send one invoice first if the ledger is empty. With a real LLM, this costs one call.

## HTTPS on one machine

Choose the mode at setup. Then run `start`, `ask` and `audit` as before.

| Command | Who does TLS |
| --- | --- |
| `setup` | Nobody. Plain HTTP on 127.0.0.1. |
| `setup --tls sidecar` | Each sidecar, for incoming and outgoing connections. |
| `setup --tls proxy` | Caddy for incoming connections. Each sidecar for outgoing connections. |

- `setup` creates a dev TLS CA in `.pki/poc/tls/`. The sidecars trust it.
- In proxy mode, `setup` writes `.sidecar/poc/Caddyfile`, and `start` runs Caddy.
- The agents always use plain HTTP to their own sidecar on 127.0.0.1.

## Run it on two machines

Machine A runs the mock ANS and the root side. Machine B runs the invoice side.
In this example, A is `pc-a.lan` and B is `pc-b.lan`.

1. On A, create everything with the real addresses:

   ```
   uv run python -m demo setup --tls sidecar --listen 0.0.0.0 \
     --root-url https://pc-a.lan:9101 --invoice-url https://pc-b.lan:9201 \
     --ans-url http://pc-a.lan:8900 --tls-name pc-a.lan --tls-name pc-b.lan
   ```

   On Windows PowerShell, write the command on one line, or end each line with a backtick (`` ` ``).
2. Copy the folders `.pki/poc` and `.sidecar/poc` from A to the repository root on B.
3. Open the firewall: on A for ports 9101 and 8900, on B for port 9201.
4. On A, run `uv run python -m demo start --side root`.
5. On B, run `uv run python -m demo start --side invoice`.
6. On A, run `ask` as on one machine.
7. To audit, copy `.ledger/poc/invoice` from B to A. Then run `audit` on A.

- Both sides must accept incoming connections. Each sidecar calls the other for cards, certificates and receipts.
- The mock ANS link is plain HTTP, so the configs set `allow_insecure_http`. Use only a trusted network.
- This copies both private keys to both machines. That is acceptable for a demo. In a real deployment, each side creates its own key.
- If a router is between the machines, forward the ports, or use a tunnel.

## Ports

| Process | Port |
| --- | --- |
| Mock ANS | 8900 |
| Root agent | 8000 |
| Invoice agent | 8001 |
| Plain agent | 8002 |
| Rogue server (only during `untrusted-ca`) | 8003 |
| Root sidecar: public, local | 9101, 9102 |
| Invoice sidecar: public, local | 9201, 9202 |
| Caddy: root site, invoice site | 9443, 9444 |

## If something goes wrong

| Problem | Do this |
| --- | --- |
| `the PoC is already running` | Run `stop`. |
| A process does not start | Read its log in `.sidecar/poc/run/`. |
| `OPENROUTER_API_KEY must be set` | Add the key to `poc/agent/.env`, or use `start --scripted`. |
| `the proxy mode needs Caddy` | Install Caddy, or start it yourself with the Caddyfile. |
| A port is in use | Stop the other program, or run `stop`. |
