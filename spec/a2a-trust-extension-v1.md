# a2a-trust extension, version 1

| | |
| --- | --- |
| URI | `https://scimathist.github.io/a2a-trust/ext/v1` |
| Status | Draft. Published at the URI through GitHub Pages, from `docs/ext/v1/index.md`. |
| Reference implementation | `a2a_trust` in this repository |

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1 Overview

a2a-trust is an A2A extension. A sidecar process beside each agent applies it, so
the agent itself needs no code changes. Between two agents that both run it:

- every message carries a signed **envelope** bound to the sender's ANS identity
  certificate;
- the receiver checks the certificate, its ANS status and the signature **before**
  the message reaches its agent;
- each side writes every message to an append-only, hash-chained, signed
  **ledger** before the message leaves or reaches the agent;
- **receipts** let the sender prove that a message was received, and gap reports
  and timeouts make every unreceipted message visible;
- an **auditor** can check one agent's ledger against the envelopes its peers hold.

What it does not guarantee:

- It does not hide content. Use TLS for that (section 10).
- A receipt proves receipt, not that the receiver acted or acted correctly.
- When a peer is silent, no protocol can show whether it received the message.
  The sender's ledger then proves that it sent and resent the message.

Payloads never enter the ledger. Only hashes and signatures do.

## 2 Terms

| Term | Meaning |
| --- | --- |
| Agent | An A2A agent. It talks plain HTTP to its own sidecar on the same host. |
| Sidecar | The process that applies this extension for one agent. |
| Peer | The other agent and its sidecar. |
| ANSName | `ans://v{major}.{minor}.{patch}.{agentHost}` (ANS-2). |
| Envelope | The signed record sent with each message, in an HTTP header. |
| Message | A real A2A request or reply. It has a sequence number. |
| Ack-only | An envelope that carries only a receipt. It has no sequence number and no body. |
| Receipt | The `ack` field of an envelope. It names the messages received from the peer. |

## 3 Declaring the extension

An agent that supports a2a-trust MUST publish this entry in
`capabilities.extensions` of its agent card:

```json
{
  "uri": "https://scimathist.github.io/a2a-trust/ext/v1",
  "description": "Signed envelopes and a tamper-evident audit ledger.",
  "required": true,
  "params": {
    "ansName": "ans://v1.0.0.invoice.example.org",
    "agentId": "0f5c2b1e-...",
    "certUrl": "https://invoice.example.org/a2a-trust/cert.pem",
    "ledgerUrl": "https://invoice.example.org/a2a-trust/ledger"
  }
}
```

| Param | Rule |
| --- | --- |
| `ansName` | The agent's ANSName. Its `agentHost` MUST be the host the peer was configured with. |
| `agentId` | The ANS agent ID, 1 to 128 characters from `A-Z a-z 0-9 . _ : -`. Used for the status lookup (section 5.3). |
| `certUrl` | Where the identity certificate chain is served (section 7). |
| `ledgerUrl` | Where ack-only envelopes are posted (section 7). |

Rules for the card:

- `required` MUST be `true`. A client that does not support the extension cannot
  talk to this agent.
- `params` MUST hold exactly these four string members.
- The card MUST declare the extension exactly once.
- `certUrl` and `ledgerUrl` MUST be absolute `http` or `https` URLs with no
  credentials and no fragment, and MUST have the same scheme, host and port as the
  address the peer reached the card at.
- `capabilities.streaming` MUST be `false` (section 11).
- Every interface in `supportedInterfaces`, and `url` if present, MUST point at
  the sidecar's public address.

A receiving implementation MUST refuse a card that breaks any of these rules. It
MUST limit the card to 64 KiB, `extensions` to 32 entries and
`supportedInterfaces` to 16 entries.

## 4 Activation

Every request between sidecars MUST carry the extension URI in the
`A2A-Extensions` header (comma-separated if there are several). A request without
it MUST be refused with HTTP 400, before it is logged and before it reaches the
agent. Replies SHOULD carry the same header.

## 5 Identity

### 5.1 Identity certificate

Each agent has one ECDSA P-256 identity key, certified by an ANS Identity
Certificate. The certificate MUST meet ANS-2:

- exactly one URI SAN, the ANSName, and exactly one DNS SAN, the `agentHost`;
- key usage `digitalSignature`; extended key usage `clientAuth`;
- no Common Name, or a Common Name equal to `agentHost`;
- a chain of at most 4 certificates to a root in the verifier's trust store, valid
  at the time of the check.

The chain is served as PEM at `certUrl`, leaf first, at most 32 KiB.

### 5.2 Fingerprint

A certificate's fingerprint is `SHA256:` followed by the lower-case hex SHA-256 of
the full certificate DER. Envelopes name the sender's certificate by fingerprint.
Fingerprints MUST be compared in constant time.

### 5.3 Status

A sidecar MUST check the peer's ANS status before it accepts the peer, and MUST
fail closed. It reads the badge from the ANS Transparency Log
(`GET /v1/agents/{agentId}`) with the card's `agentId`. The peer passes only if:

- the badge event names the same `agentId` and ANSName;
- the badge status is `ACTIVE` or `WARNING`;
- the event attests the certificate's fingerprint.

### 5.4 Verifying a peer

A sidecar MUST contact only peers in its configuration. To verify a peer it:

1. fetches the card from the configured address and checks it (section 3);
2. checks that `ansName`'s `agentHost` is the configured peer host;
3. fetches the chain at `certUrl` and verifies it (5.1);
4. checks that the certificate's ANSName equals `ansName`;
5. checks the status (5.3).

It MAY cache a verified peer, and SHOULD check it again at least every 60
seconds. If an envelope names a different certificate fingerprint, it MUST verify
the peer again once, and refuse the envelope if it still differs.

## 6 Envelope

### 6.1 Encoding

The envelope travels in the HTTP header `A2A-Trust-Envelope`. Its value is the
base64url encoding, without padding, of the envelope's canonical JSON. The header
MUST NOT exceed 8192 characters.

Canonical JSON is RFC 8785 (JCS) restricted to: object keys of ASCII letters,
digits and `_`; integers in the range ±(2^53 − 1); no floats; no duplicate keys. A
receiver MUST refuse a header whose decoded bytes are not exactly the canonical
form of the value they hold.

Hashes are SHA-256. Hashes and signatures are lower-case hex.

### 6.2 Fields

| Field | Type | Rule |
| --- | --- | --- |
| `v` | integer | `1` |
| `kind` | string | `msg` (a message) or `ack-only` |
| `sender` | string | Sender's ANSName |
| `sender_cert` | string | Fingerprint of the sender's certificate |
| `receiver` | string | Receiver's ANSName. MUST differ from `sender`. |
| `conv` | hex or null | SHA-256 of the UTF-8 `contextId` of the A2A message, or null if there is none |
| `seq` | integer | Message number to this receiver, from 1. `0` for `ack-only`. |
| `prev` | hex | Hash of the previous message to this receiver. Zero hash for `seq` 1 and for `ack-only`. |
| `payload_hash` | hex | SHA-256 of the HTTP body bytes. Zero hash for `ack-only`, whose body MUST be empty. |
| `ack` | object | The receipt for messages from the receiver (6.3) |
| `abandoned` | array | Sender's seqs to this receiver that it gave up on (8.5), increasing, at most 32 |
| `ack_policy` | string | `piggyback` or `immediate` (8.3) |
| `pin` | object | `{"block": hex, "head": hex}`: the sender's ledger state before this envelope's entry (9) |
| `sig` | hex | Signature (6.4) |

The zero hash is 32 zero bytes. Every object MUST have exactly the listed members.

### 6.3 Receipt (`ack`)

| Member | Rule |
| --- | --- |
| `upto` | Highest seq N such that every message 1..N from the peer arrived or was abandoned. `0` if none. |
| `upto_hash` | Envelope hash (6.4) of message `upto`. Zero hash if `upto` is 0 or that message was abandoned. |
| `also` | `[[seq, hash], …]`: messages that arrived above a gap |
| `missing` | Gaps open longer than the reorder window |

`also` and `missing` hold increasing seqs in `upto+1 .. upto+32`, and no seq is in
both. A receipt MUST NOT claim a message past a gap except in `also`.

### 6.4 Signature

- The **envelope hash** is SHA-256 of the canonical JSON of every field except
  `sig`. It names the envelope in `prev`, `upto_hash` and `also`.
- `sig` is a deterministic (RFC 6979), low-S ECDSA P-256 / SHA-256 signature over
  `len(tag) ‖ tag ‖ envelope hash`, where `tag` is `a2a-trust/v1/envelope` and
  `len(tag)` is 2 bytes, big-endian. It is encoded as 64 bytes `r ‖ s`.
- A verifier MUST refuse a high-S signature.

The ledger uses the tags `a2a-trust/v1/entry` and `a2a-trust/v1/block`, so a
signature made for one purpose never verifies for another.

## 7 Endpoints

A sidecar serves, at its public address:

| Method and path | Use |
| --- | --- |
| `GET /.well-known/agent-card.json` | The card with the extension (section 3) |
| `GET` at `certUrl` | The identity certificate chain, PEM |
| `POST` at `ledgerUrl` | An ack-only envelope with an empty body. Answer 204. |
| `POST` at the JSON-RPC interface URL | A2A JSON-RPC requests with an envelope |

The reference implementation uses `/a2a-trust/cert.pem` and `/a2a-trust/ledger`;
peers MUST use the URLs from the card.

## 8 Protocol

### 8.1 Receiving a request

The receiving sidecar MUST, in this order, and before anything is logged:

1. check activation (section 4);
2. decode the envelope; `kind` MUST be `msg`;
3. parse the body as JSON-RPC; refuse streaming methods (section 11); check that
   `conv` matches the body's `contextId`;
4. refuse a sender that is not a configured peer, and verify the peer (5.4);
5. check that `receiver` is itself, that `sender` and `sender_cert` match the
   verified peer, that `sig` verifies, and that `payload_hash` matches the body;
6. check `seq` (8.4).

Then it logs the message (RECV), fsyncs, and passes the body to its agent, with the
request's `A2A-Version` header if it has the form `major.minor`. It logs
the agent's answer as a new message (SEND) with an envelope that carries the
receipt, and only then returns it.

If any check fails, the body MUST NOT reach the agent.

### 8.2 Sending a request

The sending sidecar logs the message (SEND) and fsyncs before the request leaves.
It checks the reply's envelope as in 8.1 steps 2, 4 and 5 (the sender MUST be the
peer it called), logs it (RECV), and only then gives the reply to its agent. A
reply without a valid envelope MUST NOT reach the agent.

The request carries the agent's `A2A-Version` header. If the agent sent none, or a
malformed one, and for every resend, the sidecar sends the `protocolVersion` of the
peer card's JSON-RPC interface. A2A 1.x servers read a request without this header
as version 0.3. The header is not signed: a forged value can only make the agent
refuse the request.

At most 32 messages to one peer may wait for a receipt. A sender MUST NOT send
more until receipts arrive.

### 8.3 Receipts

- **Piggyback (default):** the receipt rides on the next envelope to that peer, in
  any conversation. A reply carries the receipt for its request.
- **Ack-only:** if no envelope has carried an owed receipt within the ack delay, the
  receiver posts an ack-only to the peer's `ledgerUrl`. An ack-only is never
  receipted.
- **Immediate:** a sender MAY set `ack_policy` to `immediate` for a message. The
  receiver then posts an ack-only to the sender's `ledgerUrl` **before** its agent
  sees the message. If that receipt cannot be delivered, the receiver MUST NOT act
  on the message, now or later. It refuses the request with code
  `receipt_undelivered` (section 12). A later resend of that message is receipted
  but never acted on. The sender's agent decides whether to send a new request.

### 8.4 Numbering, duplicates and gaps

- Messages from one sender to one receiver are numbered 1, 2, 3 across all
  conversations. Each names the hash of the one before in `prev`. A message whose
  `prev` does not match is logged with an anomaly entry.
- A receiver MUST refuse a seq more than 32 above its `upto` (too far ahead) or 32
  or more below it (stale).
- A message that arrives again with the same envelope hash is a duplicate. It is
  not logged again and MUST NOT reach the agent. The receiver answers it with a
  fresh receipt.
- A message with a seq already received but a different envelope hash is
  equivocation. The receiver logs it as evidence and refuses it.
- When a gap stays open longer than the reorder window, the receiver logs it as
  missing and lists it in `missing`.

### 8.5 Resends, timeouts and abandons

- The sender resends an unreceipted message with the same bytes every resend
  interval, and at once when the peer lists it in `missing`. A resend adds no log
  entry.
- At the ack deadline, the sender logs a TIMEOUT, gives up, and lists the seq in
  `abandoned` until the peer's `upto` passes it.
- A receiver that sees a seq in `abandoned` logs CLOSED, moves `upto` past it, and
  refuses the message if it arrives later.
- After a restart, a sender gives up on every unreceipted message at once,
  because payloads are never stored.
- A late reply to a resent message is logged and receipted, but not given to the
  agent.

### 8.6 Timing

All values are tunable per sidecar. The reference defaults are guesses, not
measurements:

| Setting | Default |
| --- | --- |
| Seal a block after | 64 entries or 5 s |
| Ack delay | 0.5 s |
| Reorder window | 1 s |
| Resend interval | 5 s |
| Ack deadline | 120 s |
| Peer re-check | 60 s |

## 9 Ledger

Each sidecar keeps one append-only log. The full design is in
`A2A Audit Ledger.html`; this section states what peers rely on.

- Every event (SEND, RECV, ACK, TIMEOUT, MISSING, CLOSED, ANOMALY, EQUIVOCATION) is
  one entry, written under one lock and fsynced before the message leaves or the
  payload reaches the agent.
- Each entry names the previous head; its hash is the new head. Entries are signed
  with the `entry` tag.
- Every 64 entries or 5 seconds, open entries are sealed into a block: a Merkle
  root (leaf prefix `0x00`, node prefix `0x01`), the previous block's hash, and the
  signing certificate's fingerprint. Blocks are signed with the `block` tag.
- Each envelope's `pin` is the sender's state before its own entry. Peers keep the
  envelopes they receive, so a rewritten log no longer matches the pins they hold.

An auditor checks one agent's log with its certificates and the envelopes its
peers hold. It reports broken chains, bad signatures, pins that do not match,
skipped seqs, receipts for messages never sent, receipts that claim unlogged
messages, unreported gaps, and messages with neither a receipt nor a timeout.

## 10 Transport

- Each sidecar both opens connections (to send) and accepts them (for requests,
  card and certificate fetches, and ack-only receipts). So every party MUST be
  reachable by its peers, also a party that only sends requests.
- A sidecar SHOULD use HTTPS for any link that leaves the host. It MAY serve
  HTTPS itself, sit behind a TLS-terminating proxy, or send through a
  TLS-originating proxy. Whoever opens an HTTPS connection MUST check the server
  certificate.
- The ANS identity certificate is for signing, not for TLS (it has EKU
  `clientAuth` only). TLS uses a separate server certificate.
- The agent's link to its own sidecar stays on the local host. The sidecar MUST
  NOT forward to unconfigured peers.

## 11 Out of scope in version 1

- Streaming (`SendStreamingMessage`, `SubscribeToTask`, SSE). Cards declare
  `streaming: false`, and sidecars refuse streaming requests before logging them.
- Push notifications.
- Bindings other than JSON-RPC over HTTP.
- Card signatures, and mTLS or DPoP with ANS server certificates.

## 12 Errors

Between sidecars, a refused request gets an HTTP error with the JSON body
`{"error": "<reason>", "code": "<code>"}` and no envelope.

| Status | When |
| --- | --- |
| 400 | Not activated, no or malformed envelope, wrong kind, bad body, streaming, wrong conversation |
| 403 | Unknown peer, or the peer failed verification |
| 409 | Envelope rejected (wrong receiver or identity, bad signature, payload mismatch, stale, too far ahead, equivocation, abandoned), or a duplicate |
| 413 | Body over 1 MiB |
| 503 | `receipt_undelivered` (8.3), or too many unreceipted messages |

Toward its own agent, a sidecar returns a refused call as a JSON-RPC error:

```json
{"jsonrpc": "2.0", "id": 1,
 "error": {"code": -32050, "message": "receipt could not be delivered; the peer did not act",
           "data": {"code": "receipt_undelivered", "status": 503}}}
```

`data.code` is `receipt_undelivered` or `refused`. A sidecar MUST NOT pass a peer's
error text to its agent: the peer's error body is unsigned.

## 13 Security notes

- Every card, certificate, envelope, header and body from a peer is untrusted. It
  is checked before it is logged or used.
- Payloads, private keys and secrets are never logged.
- A receiver that controls its own sidecar can ignore `immediate`. The rule
  protects against faults, not against a dishonest receiver. Use explicit
  confirmation messages when a signed authorization before an action is needed.
- Failing closed: if ANS cannot be reached, peers are refused.

## 14 Versioning

The URI ends in the major version. A change that an existing implementation would
refuse or misread needs a new URI (`/v2`) and a new envelope `v`. Implementations
MUST refuse an envelope whose `v` they do not know.
