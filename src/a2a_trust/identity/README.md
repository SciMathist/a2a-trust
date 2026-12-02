# `a2a_trust.identity`

This package verifies the identity of an A2A peer. It uses the Agent Name Service (ANS).
It contains logic and value types only. It does no network I/O.

## Main types

| Module | Type or function | Use |
| --- | --- | --- |
| `names` | `ANSName` | Parse and format `ans://v{major}.{minor}.{patch}.{agentHost}`. |
| `signing` | `Purpose`, `Signer`, `KeySigner`, `verify_signature` | Sign and verify data with the P-256 identity key. |
| `fingerprint` | `CertFingerprint` | Identify one certificate as `SHA256:<hex>`. |
| `trust_store` | `TrustStore` | Hold the trusted root certificates. |
| `certificates` | `verify_identity_certificate`, `VerifiedIdentity` | Verify a peer certificate chain. |
| `status` | `StatusClient`, `require_active`, `LifecycleStatus` | Check the ANS lifecycle status. |

## Verify a peer

1. Load the peer chain with `load_pem_chain(pem)`. Put the leaf first.
2. Call `verify_identity_certificate(chain, trust_store, now)`. Use a time-zone aware `now`.
3. Call `await require_active(status_client, identity)`.
4. Use `identity.public_key` to verify the peer signatures.

Each failed step raises `CertificateRejectedError`. Its `reason` is a `RejectReason` code.

## Sign data

1. Make a `KeySigner` from the P-256 private key.
2. Call `signer.sign(purpose, data)` with `Purpose.ENVELOPE`, `Purpose.BLOCK` or `Purpose.ENTRY`.
3. Verify with `verify_signature(public_key, purpose, data, signature)`.

## Add a status backend

1. Write a class with `async def status(self, identity) -> LifecycleStatus`.
2. Raise `StatusUnavailableError` for each failure. Do not return a guess.
3. Put the class outside the core if it does network I/O.

`StaticStatusClient` is the in-memory backend for tests.

## Rules

- The identity key is ECDSA P-256. The package rejects other keys.
- A certificate must have these items (ANS-2):
  - KU `digitalSignature` and EKU `clientAuth`.
  - Exactly two SAN entries: one ANSName URI and one DNS name equal to its host.
  - No Common Name, or one Common Name equal to the host.
- The fingerprint is SHA-256 over the full certificate DER, not over the public key.
  A renewed certificate gets a new fingerprint.
- Only `ACTIVE` passes the status check. An unknown status fails.
- Signatures are 64 bytes (`r || s`), deterministic and low-S. The verifier rejects high-S signatures.
- Each signature has a purpose tag. A signature for one purpose does not verify for another purpose.
- Error messages contain only the reason code. They never contain text from the peer.
