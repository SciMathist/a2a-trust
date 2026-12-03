# a2a-trust

A trust layer for agent-to-agent ([A2A](https://a2a-protocol.org)) communication. A
**sidecar** process runs beside each agent and handles the trust work, so the agent
itself needs no code changes:

- **Identity.** Every message is signed with the agent's ANS identity key. The receiver
  checks the certificate, its ANS status and the signature before its agent sees anything.
- **Audit ledger.** Each side writes every message to an append-only, hash-chained,
  signed log before the message leaves or reaches the agent. Payloads never enter the
  log; only hashes and signatures do.
- **Receipts.** Each message is receipted by the peer. Gaps are reported, unreceipted
  messages are resent, and messages that are never receipted are recorded as timed out.
- **Audit.** An auditor checks a log against the signed envelopes its peers hold, so a
  changed, deleted or rewritten log is caught, even if it was re-signed with the real key.

## Extension URI

a2a-trust is an A2A extension. Its URI is:

```
https://scimathist.github.io/a2a-trust/ext/v1
```

- **Spec.** The URI serves the spec. The source is
  [`spec/a2a-trust-extension-v1.md`](spec/a2a-trust-extension-v1.md).
- **Agent card.** The sidecar adds the extension entry to `capabilities.extensions`
  of your agent's card. You do not edit the card.
- **Requests.** The sidecar sends the URI in the `A2A-Extensions` header.
- **Versions.** The `v1` URI identifies one version. A change that breaks peers gets
  a new URI, such as `.../ext/v2`.

> **Status: proof of concept.** Identity uses a mock ANS (`mock_ans`) that issues
> ANS-2 style certificates. It is for development only. Swapping in the official ANS is
> planned. Streaming, push notifications and gRPC are not covered yet.

## How it fits together

```
 your agent A                                                  your agent B
 (localhost) ──► A's sidecar ══ signed envelopes over HTTP(S) ══► B's sidecar ──► (localhost)
                     │                                               │
                 A's ledger                                      B's ledger
                     └──────────── both check status in ANS ─────────┘
```

Each sidecar has two listeners:

| Listener | Who uses it | Address |
| --- | --- | --- |
| Local | Your agent, to call peers | `http://127.0.0.1:<local_port>/peers/<peer host>` |
| Public | Peers, to call your agent | `public_url` (your machine, or a proxy in front of it) |

## Repository

| Path | Contents |
| --- | --- |
| `src/a2a_trust/` | The framework: identity, ledger, extension, sidecar, command line |
| `src/mock_ans/` | Development-only mock ANS: certificate authority, registry, transparency log |
| `spec/` | The extension spec |
| `poc/` | A ready-made demo with two ADK agents. See [`poc/README.md`](poc/README.md) |
| `tests/` | Unit, integration and PoC tests |

Package guides: [identity](src/a2a_trust/identity/README.md),
[ledger](src/a2a_trust/ledger/README.md), [sidecar](src/a2a_trust/sidecar/README.md),
[mock ANS](src/mock_ans/README.md).

## Install

1. Install Python 3.11 and [`uv`](https://docs.astral.sh/uv/).
2. Clone the repository.
3. From the repository root, run `uv sync --frozen --extra dev`.

The commands below run from the repository root and work the same on Windows and
Linux. A `\` at a line end continues the command on Linux; on PowerShell, write the
command on one line or use a backtick (`` ` ``).

## Try the demo

The fastest way to see it work is the PoC: two ADK agents, both sidecars, a mock ANS
and a set of attack scenarios, all started by one tool:

```
cd poc
uv run python -m demo setup
uv run python -m demo start --scripted
uv run python -m demo ask "Invoice INV-7 from Acme. Total: 120.50 EUR"
uv run python -m demo scenario all
uv run python -m demo stop
```

See [`poc/README.md`](poc/README.md) for HTTPS and two-machine runs.

## Use it with your own agents

This example puts two of your own agents behind sidecars: **alice** calls **bob**.
Any A2A agent that speaks JSON-RPC works. The examples use ADK.

| | alice | bob |
| --- | --- | --- |
| ANS name | `ans://v1.0.0.alice.agents.example` | `ans://v1.0.0.bob.agents.example` |
| Agent | `127.0.0.1:8100` | `127.0.0.1:8200` |
| Sidecar, public | `127.0.0.1:9100` | `127.0.0.1:9200` |
| Sidecar, local | `127.0.0.1:9110` | `127.0.0.1:9210` |

`agents.example` names never resolve on the internet; the sidecar configs map each name
to a real address.

### 1. Serve each agent on localhost

Each agent must be an A2A server that serves its card, **also an agent that only makes
calls**: peers fetch its card through its sidecar to verify it.

```python
# bob.py
from google.adk.a2a.utils.agent_to_a2a import to_a2a
from google.adk.agents.llm_agent import Agent

root_agent = Agent(
    model="...",  # your model
    name="bob",
    description="Answers questions about invoices.",
    instruction="Answer briefly.",
)
app = to_a2a(root_agent, host="127.0.0.1", port=8200)
```

```
uv run uvicorn bob:app --host 127.0.0.1 --port 8200
```

Serve alice the same way on port 8100. Always bind `127.0.0.1`: peers must reach your
agent only through its sidecar.

### 2. Start the mock ANS and register both agents

```
uv run mock-ans init
uv run mock-ans serve
```

In a second terminal:

```
uv run mock-ans register --ans-name ans://v1.0.0.alice.agents.example --out .pki/alice
uv run mock-ans register --ans-name ans://v1.0.0.bob.agents.example --out .pki/bob
```

Each `register` creates an identity key, gets a certificate, and prints the **agent
id**. The files go to `.pki/<name>/`: `identity-key.pem`, `identity-chain.pem` and
`agent-id`. The mock ANS root certificate is `.pki/mock-ans/root-cert.pem`.

### 3. Write a sidecar config for each agent

`bob.toml` (paths are relative to this file):

```toml
ans_name    = "ans://v1.0.0.bob.agents.example"
agent_id    = "<bob's agent id>"
agent_url   = "http://127.0.0.1:8200"
public_url  = "http://127.0.0.1:9200"
public_port = 9200
local_port  = 9210
ledger_dir  = ".ledger/bob"
tl_url      = "http://127.0.0.1:8900"

[identity]
key        = ".pki/bob/identity-key.pem"
chain      = ".pki/bob/identity-chain.pem"
trust_root = ".pki/mock-ans/root-cert.pem"

[peers]
"alice.agents.example" = "http://127.0.0.1:9100"
```

`alice.toml` is the same with alice's values: ports 8100, 9100 and 9110, and
`"bob.agents.example" = "http://127.0.0.1:9200"` under `[peers]`.

Every setting, including HTTPS and timings, is described in the
[sidecar guide](src/a2a_trust/sidecar/README.md).

### 4. Start both sidecars

```
uv run a2a-trust sidecar --config alice.toml
uv run a2a-trust sidecar --config bob.toml
```

### 5. Let alice call bob through her sidecar

Give alice bob's card URL **through her own sidecar**:

```
http://127.0.0.1:9110/peers/bob.agents.example/.well-known/agent-card.json
```

With ADK, that is the `agent_card` of a remote sub-agent:

```python
from google.adk.agents.remote_a2a_agent import RemoteA2aAgent

bob = RemoteA2aAgent(
    name="bob",
    description="Answers questions about invoices.",
    agent_card="http://127.0.0.1:9110/peers/bob.agents.example/.well-known/agent-card.json",
)
# add bob to alice's sub_agents
```

That is the only change on alice's side. Her sidecar verifies bob, signs and logs the
request, checks and logs bob's reply, and only then gives the reply to alice.

### 6. Audit the ledgers

After some traffic, wait a second for the receipts, then check alice's log against the
envelopes bob holds:

```
uv run a2a-trust audit --log .ledger/alice/ledger.jsonl \
  --agent ans://v1.0.0.alice.agents.example \
  --trust-root .pki/mock-ans/root-cert.pem \
  --cert .pki/alice/identity-chain.pem --cert .pki/bob/identity-chain.pem \
  --peer-log .ledger/bob/ledger.jsonl
```

It prints a JSON report and exits with 1 if it finds a problem.

### Things to know

- **Both agents need a sidecar.** A sidecar refuses peers whose card does not declare
  the extension, and refuses requests without a signed envelope.
- **Both sides must accept connections.** Each sidecar calls the other for cards,
  certificates and receipts, also when only one agent sends requests.
- **Streaming is not supported yet.** The sidecar tells clients so through the card, and
  refuses streaming calls.
- **HTTPS.** The sidecar can serve HTTPS itself (`tls_cert`, `tls_key`), sit behind a
  proxy, or send through one (`outbound_proxy`). Plain `http://` is refused for other
  machines unless you set `allow_insecure_http`.
- **Revocation.** `uv run mock-ans revoke --agent-id <id> --reason KEY_COMPROMISE` makes
  peers refuse that agent at their next status check (every 60 s by default).

## Development

```
uv run pytest                     # all tests; no LLM or network outside this machine
uv run ruff check src tests poc   # lint, including docstrings
uv run ruff format src tests poc  # format
```

`uv.lock` pins every version.
