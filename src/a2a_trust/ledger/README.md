# `a2a_trust.ledger`

This package keeps a tamper-evident audit log for one agent.
It contains logic and value types only. It does no network I/O.
The sidecar (Phase 4) moves envelopes over HTTP and calls this package.

## Main types

| Module | Type or function | Use |
| --- | --- | --- |
| `codec` | `canonical`, `encode_header`, `decode_header` | Make canonical JSON. Encode the `A2A-Trust-Envelope` header (8 KiB cap). |
| `records` | `Envelope`, `Ack`, `Entry`, `Block` | Hold the signed records. Parse untrusted input strictly. |
| `store` | `LogStore`, `FileLogStore`, `MemoryLogStore` | Keep the log. One `append` is one fsync. |
| `log` | `Ledger`, `EntrySpec` | Write entries in batches. Seal blocks. Refuse a broken log at startup. |
| `session` | `Session`, `Received`, `Due` | Run the protocol for each peer: numbers, receipts, gaps, resends, abandons. |
| `auditor` | `audit`, `AuditReport` | Check a log, its signatures, the pins that peers hold, and the receipts. |
| `merkle` | `merkle_root`, `merkle_proof`, `verify_proof` | Make and check block roots and proofs. |
| `settings` | `LedgerSettings` | Hold the timing values, in milliseconds. |

## Start a session

1. Make a `FileLogStore` for the log file.
2. Make a `Ledger` with the store, the signer, the certificate fingerprint, the settings and a clock.
3. Call `Session.restore(...)`. This rebuilds the state from the log.
4. Call `restart()`. Send an ack-only to each peer in `Due.ack_only`.

## Send a message

1. Call `session.send(peer, conv, payload)`.
2. Put `envelope.encode()` in the `A2A-Trust-Envelope` header.
3. Send the request only after `send` returns. The entry is then on disk.

If `send` raises `WindowFullError`, wait for receipts. Do not send.

## Receive a message

1. Verify the peer certificate and its status (`a2a_trust.identity`).
2. Call `session.receive(envelope, payload, identity)`.
3. If `received.ack_now` is true, send `session.ack_only(peer)` first.
4. Give the payload to the agent only if `received.deliver` is true.
5. Send each message in `received.resend` again.

If `receive` raises `EnvelopeRejectedError`, refuse the request. Do not give the payload to the agent.

## Run the timers

Call `session.tick()` often, for example every 100 ms. Then:

- Send each message in `Due.resend` again, with the same bytes.
- Send an ack-only to each peer in `Due.ack_only`.
- Tell the agent about each message in `Due.timed_out`.

Call `ledger.seal_if_due()` on the same schedule.

## Rules

- Payloads never enter the log. Only hashes and signatures do.
- An entry is on disk before its message leaves and before its payload reaches the agent.
- Messages to one peer have the numbers 1, 2, 3 across all conversations. Each names the hash of the one before.
- An ack never claims a message past a gap. A gap open past the reorder window is reported and logged as `MISSING`.
- At the deadline, the sender logs `TIMEOUT` and abandons the message. The receiver logs `CLOSED` and refuses the message if it arrives later.
- A restart abandons every unacked message, because the payloads are gone.
- At most 32 messages to one peer can wait for a receipt.
- Each block names the certificate whose key signed it and all its entries. Call `ledger.rotate(...)` to change the key. It seals first.
- Run the auditor on a quiet log. A message in flight shows as a finding.
