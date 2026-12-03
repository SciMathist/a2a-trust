# `a2a_trust.sidecar`

The sidecar runs beside one A2A agent. It signs, checks and logs every message
between the agent and its peers. The agent needs no code changes.

```
agent ──► local listener ─┐                    ┌─► public listener ──► agent
          127.0.0.1       │  sidecar ═ HTTP(S) ═ sidecar    (via your proxy)
agent ◄───────────────────┘                    └────────────────────► agent
```

## Main types

| Module | Type or function | Use |
| --- | --- | --- |
| `config` | `load_config`, `SidecarConfig` | Read and check the TOML config. |
| `peers` | `PeerDirectory`, `Peer` | Verify a peer from its card, certificate and ANS status. Cache it for 60 s. |
| `node` | `Node` | Run the protocol: inbound, outbound, receipts, resends, timeouts. |
| `public` | `create_public_app` | The listener for peers. |
| `local` | `create_local_app` | The listener for the agent. It binds to 127.0.0.1 only. |
| `app` | `build`, `serve` | Wire the parts. Run the listeners and the timers. |

## Routes

| Listener | Method and path | Use |
| --- | --- | --- |
| Public | `GET /.well-known/agent-card.json` | The agent card. It declares the extension and points at `public_url`. |
| Public | `GET /a2a-trust/cert.pem` | The identity certificate chain. |
| Public | `POST /a2a-trust/ledger` | Ack-only receipts from peers. |
| Public | `POST /` | A2A JSON-RPC requests from peers. |
| Local | `GET /peers/{host}/.well-known/agent-card.json` | The peer card. It points back at the local listener. |
| Local | `POST /peers/{host}` | Send a request to the peer. |

## Run a sidecar

1. Register the agent with ANS. Keep the key, the certificate chain and the agent ID.
2. Write a config file (see below).
3. Run `a2a-trust sidecar --config sidecar.toml`.
4. Give the agent the URL `http://127.0.0.1:<local_port>/peers/<peer host>`.

## Config

```toml
ans_name   = "ans://v1.0.0.invoice.example.org"
agent_id   = "0f5c…"                          # from ANS
agent_url  = "http://127.0.0.1:8001"          # the agent; loopback only
public_url = "https://invoice.example.org"    # the address peers use
public_host = "127.0.0.1"                     # where the public listener binds
public_port = 9101
local_port  = 9102                            # always bound to 127.0.0.1
ledger_dir  = "ledger"
tl_url      = "https://transparency.ans.example"
# tls_ca_file = "private-ca.pem"              # adds a private CA to the system CAs
# tls_cert = "tls/fullchain.pem"              # serve HTTPS in the sidecar (with tls_key)
# tls_key  = "tls/privkey.pem"
# outbound_proxy = "http://127.0.0.1:7000"    # a TLS-originating proxy for https calls
# allow_insecure_http = false

[identity]
key        = "identity-key.pem"
chain      = "identity-chain.pem"
trust_root = "ans-root.pem"

[peers]                                       # agent host = peer public_url
"assistant.example.org" = "https://assistant.example.org"

[ledger]                                      # optional protocol timings, in ms
n_seal = 64                                   # seal a block after this many entries
t_seal_ms = 5000                              # or once the oldest open entry is this old
ack_delay_ms = 500                            # then send an ack-only if no reply carried it
reorder_window_ms = 1000                      # then report a gap as missing
resend_interval_ms = 5000                     # resend an unreceipted message this often
ack_deadline_ms = 120000                      # then log TIMEOUT and abandon it

[timing]                                      # optional sidecar timings, in ms
http_timeout_ms = 120000                      # longest wait for any HTTP answer
peer_recheck_ms = 60000                       # verify a cached peer again after this long
tick_ms = 100                                 # run the timers this often
```

The values above are the defaults. They are guesses, not measurements.

Relative paths start at the folder of the config file.

## HTTPS

Each sidecar opens connections (client) and accepts connections (server).
TLS is optional at both ends. You choose the setup for your deployment.

| Setup | Settings | Who does TLS |
| --- | --- | --- |
| Plain HTTP on one machine | none | Nobody. Loopback only. |
| TLS in the sidecar | `tls_cert`, `tls_key` | The sidecar, in both roles. |
| Proxy for incoming connections | `public_url` = the proxy address | The proxy as server. The sidecar as client. |
| One proxy for both roles | `public_url` = the proxy address, `outbound_proxy` | The proxy, in both roles. |

- As a client, the sidecar always checks the server certificate. `tls_ca_file` adds a private CA to the system CAs.
- With `outbound_proxy`, the sidecar sends each `https://` call in plain HTTP to the proxy. The `Host` header names the target as `host:port`. The proxy must open HTTPS to that target and check its certificate.
- Plain `http://` calls, for example to the local agent, never go to the proxy.
- The standard `HTTPS_PROXY` variable also works when `outbound_proxy` is not set. The sidecar then still does TLS, through the proxy tunnel.
- The sidecar loads `tls_cert` at startup. Restart it after you renew the certificate. A proxy such as Caddy can renew without a restart.
- Every party must accept incoming connections. Peers call back for cards, certificates and receipts.
- Plain `http://` is allowed only for loopback hosts. For other hosts, set `allow_insecure_http = true`. Do this only on a trusted network.

## Rules

- Only peers in `[peers]` are contacted or accepted. The local listener is not an open proxy.
- A request without the extension header or a valid envelope does not reach the agent. It is not logged.
- The agent sees only payloads whose envelope passed every check and was logged.
- An answer from a peer without a valid envelope is not given to the agent.
- Streaming is refused. The published cards say `streaming: false`.
- The `A2A-Version` header passes through if it has the form `1.0`. A resend uses the version in the peer card.
- To ask the peer for a receipt before it acts, send the header `A2A-Trust-Ack-Policy: immediate`.
- If that receipt cannot be delivered, the peer does not act. The request stays failed: a resend is receipted but never acted on. The agent gets the error `receipt_undelivered` and decides whether to send a new request.
- A refused agent request gets a JSON-RPC error (code -32050). `data.code` is a stable code. Peer error text never reaches the agent.
- Payloads, keys and secrets are never logged.
- Every call runs on one event loop. `Session` is not thread-safe.

## Limits

- Both sides must accept incoming connections, also a side that only sends requests.
- A resent message that gets a late reply is logged and receipted. The agent does not get that reply.
- Each log write calls fsync on the event loop. This blocks other requests for that time.
