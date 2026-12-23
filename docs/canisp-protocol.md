# CANISP/1 Protocol Reference

CANISP/1 is the internal TCP wire protocol between the CANIS server and the official Java client (`JpawClient`). It uses Mutual TLS (mTLS), newline-delimited commands, and length-prefixed UTF-8 responses.

## 1. Transport & Limits

1. **mTLS Handshake:** Both client and server validate certificates using PKCS#12 identity/trust stores over TLS 1.3 (no plaintext fallback).
2. **Authentication:** Immediately after the handshake, the client sends `|login <username>:<password>\n` and reads a length-prefixed response.
3. **Command Loop:** Requests are newline-terminated (`\n`) strings starting with `|`. Responses are framed as a **4-byte signed big-endian integer** (payload length) followed by UTF-8 payload bytes.

| Parameter | Limit |
| :--- | :--- |
| Server socket read timeout | 30 seconds |
| Client connect & read timeout | 30 seconds |
| Max command line length (server/client) | 1,048,576 characters |
| Max response payload allocation (client) | 1,048,576 bytes |

### Wire Framing Example
```text
Client -> Server: |login admin:secret\n
Server -> Client: [0x00, 0x00, 0x00, 0x02] "OK"

Client -> Server: |get payment-service\n
Server -> Client: [0x00, 0x00, 0x01, 0x2A] "|s>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."
```

## 2. Commands

All commands below require an authenticated session. Service names are case-sensitive and must match `[A-Za-z0-9._-]{1,128}`.

| Command | Description | Success Response Payload |
| :--- | :--- | :--- |
| `\|version` | Returns protocol version. | `\|s>CANISP/1` |
| `\|health` | Checks server health. | `\|s>OK` |
| `\|set <serviceName>` | Generates and stores an RSA key pair. | `\|s>OK` |
| `\|get <serviceName>` | Returns the RSA public key (Base64 X.509 SPKI). | `\|s><base64PublicKey>` |
| `\|decrypt <serviceName> <b64Payload>` | Decrypts a wrapped key with the service private key. | `\|s><base64DecryptedPayload>` |
| `\|del <serviceName>` | Deletes the active key pair for the service. | `\|s>OK` |

*Note: Private keys are never returned over the wire.*

## 3. Error Responses

Command errors use the `|s>ERROR:` prefix inside the standard 4-byte length frame. Authentication failures and unrecognized commands return plain text without `|s>`.

| Condition | Response Payload | Behavior |
| :--- | :--- | :--- |
| Unsupported command | `Unknown command` | Connection stays open |
| Key not found (`\|get`, `\|decrypt`) | `\|s>ERROR: Key not found` | `JpawClient.get` maps to `null` |
| Bad service name (`\|get`) | `\|s>ERROR: Invalid service name` | Connection stays open |
| Service already exists (`\|set`) | `\|s>ERROR: Service already exists` | Existing key is preserved |
| Bad input (`\|decrypt`) | `\|s>ERROR: Invalid input format` | Connection stays open |
| Decryption failure (`\|decrypt`) | `\|s>ERROR: Decryption failed` | Connection stays open |
| Storage/internal failure | `\|s>ERROR: Service temporarily unavailable` | **Server closes connection**; verify health before retrying |

Error responses use fixed strings and never expose stack traces, paths, credentials, or key material.

## 4. File Envelopes & Server Storage

* **Hybrid Encryption (`CANISHYB1`):** `EnvelopeCryptographer` generates a random AES key locally, encrypts the file with AES-GCM, and wraps the AES key using the CANIS RSA public key. Only the wrapped AES key is sent to CANIS during `|decrypt`—file contents never leave the client.
* **Signed Hybrid Encryption (`CANISHYB2`):** Signs the payload and header locally with a sender RSA private key (RSA-PSS SHA-256) before applying `CANISHYB1` encryption. Recipients verify the signature against a trusted sender public key before writing plaintext. (CANIS does not manage sender signing keys.)
* **Server Storage (`CANISDB1` / `CANISGCM1`):** Key pairs are serialized in the `CANISDB1` binary format, encrypted with AES-GCM under `CANIS_SECRET_KEY`, and persisted as `CANISGCM1`.

## 5. Versioning & Audit Logging

* **Protocol Versioning:** Pre-production releases may introduce breaking changes under `CANISP/1`; match client and server versions. Once production-ready, backward compatibility is guaranteed within `CANISP/1`. See the [versioning policy](versioning.md).
* **Audit Logs (`io.canis.audit`):** Emits bounded key-value records for auth, key lifecycle, decryption, and rejected commands using fixed categories (`storage_unavailable`, `internal_error`, `decryption_failed`). Passwords, raw login lines, failed usernames, private keys, payloads, paths, and stack traces are never logged. See the [audit event schema](audit-schema.md).
