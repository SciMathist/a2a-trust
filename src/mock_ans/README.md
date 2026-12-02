# `mock_ans`

This package is a dev-only mock of the Agent Name Service (ANS).
It has a private CA, a subset of the RA v2 API and the public TL badge route.
Do not use it in production. The official ANS (`ans-ra`, `ans-tl`) replaces it later.

`a2a_trust` never imports this package. The framework reaches it only over HTTP.

## Main types

| Module | Type or function | Use |
| --- | --- | --- |
| `ca` | `MockCA` | Issue ANS-2 Identity Certificates from CSRs. |
| `registry` | `Registry`, `JsonFileStore`, `MemoryStore` | Keep registrations and their lifecycle. |
| `app` | `create_app` | Serve the RA and TL routes. |
| `cli` | `main` | Run the `mock-ans` command. |

## Routes

| Method | Path | Auth | Result |
| --- | --- | --- | --- |
| `POST` | `/v2/ans/agents` | Bearer | `202`, status `PENDING_VALIDATION` |
| `POST` | `/v2/ans/agents/{agentId}/verify-acme` | Bearer | Signs the identity CSR. Status `PENDING_DNS` |
| `POST` | `/v2/ans/agents/{agentId}/verify-dns` | Bearer | Status `ACTIVE` |
| `GET` | `/v2/ans/agents/{agentId}` | Bearer | Agent details |
| `GET` | `/v2/ans/agents/{agentId}/certificates/identity` | Bearer | Certificates and chain |
| `POST` | `/v2/ans/agents/{agentId}/revoke` | Bearer | Status `REVOKED` |
| `GET` | `/v1/agents/{agentId}` | None | TL badge of the latest event. `404` before activation |

## Use the command

1. Create the CA and the API key: `mock-ans init`.
2. Start the service: `mock-ans serve`. It listens on `127.0.0.1:8900`.
3. Register an agent: `mock-ans register --ans-name ans://v1.0.0.invoice.agents.example --out .pki/agents/invoice`.
4. Give the agent's sidecar the root certificate `.pki/mock-ans/root-cert.pem` as its trust store.
5. Revoke an agent: `mock-ans revoke --agent-id <id> --reason KEY_COMPROMISE`.

All files go into `.pki/`. Git ignores this folder. Each command fails if a file it would write exists already.

## Rules

- The mock skips the ACME and DNS checks. The two verify steps only change the status.
- The CA checks each CSR against ANS-2. It then sets every certificate extension itself.
- The mock accepts and ignores `serverCsrPEM` and `serverCertificatePEM`. It issues no server certificates.
- Only the owner of the API key can read or change a registration. The badge is public.
- Error replies contain only a fixed code, for example `{"code": "ANS_NAME_TAKEN"}`.
- The badge has the V2 `TransparencyLog` shape of `api-spec-tl-v2.yaml`. The event is at `payload.producer.event`.

## Differences from the official ANS

- The mock does not sign the badge. The `signature` fields and `merkleProof` are placeholders.
- The mock emits only `AGENT_REGISTERED` and `AGENT_REVOKED`. It never emits `WARNING` or `EXPIRED` statuses.
- `nextSteps` in the registration reply has a simplified shape.
- There is one API key and one owner per `init`.
