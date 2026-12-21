# CANISP/1 Protocol Reference

## Overview

CANISP/1 is the internal TCP request/response wire protocol between CANIS and the official Java `client` library (`JpawClient`). It uses line-oriented commands and length-prefixed text responses.

---

## Transport & Limits
1. **TLS 1.3:** Client validates the server certificate chain and hostname; server validates the client certificate via an external truststore (PKCS#12 identity/trust stores, no plaintext fallback).
2. **Authentication:** Client sends a `|login` line and receives a length-prefixed response.
3. **Command Loop:** Client sends newline-terminated (`\n`) commands. Responses begin with a 4-byte signed integer length followed by UTF-8 payload bytes.

| Parameter | Limit |
| :--- | :--- |
| Server socket read timeout | 30 seconds |
| Client connect & read timeout | 30 seconds |
| Max server command line | 1,048,576 characters |
| Max client command | 1,048,576 characters |
| Max client response allocation | 1,048,576 bytes |

---

## Authentication
Send `|login username:password` immediately after the TLS handshake.

---

## Message Format
* **Commands:** Start with `|` and end with `\n`.
* **Service Names:** Must match `[A-Za-z0-9._-]{1,128}`. Names are matched exactly and are case-sensitive.
* **Response Payloads:** Command results use the string prefix `|s>`. Authentication responses and `Unknown command` are plain text inside the same length-prefixed framing.

---

## Commands
All commands require an authenticated session. Payloads shown below follow the 4-byte length prefix.

| Command | Description | Success Response |
| :--- | :--- | :--- |
| `\|version` | Returns protocol version. | `\|s>CANISP/1` |
| `\|health` | Checks server health. | `\|s>OK` |
| `\|set <serviceName>` | Generates and stores an RSA key pair. | `\|s>OK` |
| `\|get <serviceName>` | Retrieves the registered RSA public key as Base64-encoded X.509 SubjectPublicKeyInfo. | `\|s><base64-encoded-public-key>` |
| `\|decrypt <serviceName> <b64Payload>` | Decrypts payload with server private key. | `\|s><base64DecryptedPayload>` |
| `\|del <serviceName>` | Deletes the active key. | `\|s>OK` |

`|get` is the only command for retrieving a public key. Send `|get payment-service` followed by a newline. On success, the response payload is `|s><base64-encoded-public-key>`.

### Error Responses & Behavior
* **Private keys:** Never returned by the server.
* The server returns `Unknown command` for unsupported commands.
* **Missing key (`|get`, `|decrypt`):** Returns `|s>ERROR: Key not found` (`JpawClient.get` maps this to `null`).
* **Invalid or omitted service name (`|get`):** Returns `|s>ERROR: Invalid service name`.
* **Duplicate service (`|set`):** Returns `|s>ERROR: Service already exists` and keeps the original key.
* **Decryption errors (`|decrypt`):** Returns `|s>ERROR: Invalid input format` or `|s>ERROR: Decryption failed`.
* **Storage or unexpected command failure:** Returns `|s>ERROR: Service temporarily unavailable`. The connection is closed after this response; retry only after checking service health.
* **Error disclosure:** Responses contain fixed messages and never include exception text, stack traces, paths, credentials, key material, or payload contents. For CANISP/1 compatibility, this response is additive; existing error responses are unchanged.

---

## File Envelopes & Storage
* **Client-side file encryption (`CANISHYB1`):** `EnvelopeCryptographer` generates an AES key, encrypts the file locally using AES-GCM, and wraps the AES key with the CANIS public key. The `CANISHYB1` envelope stores the wrapped key, nonce, ciphertext, and auth tag.
* **Optional signed file (`CANISHYB2`):** The client first signs the complete payload and its signed-format header with a locally supplied sender RSA private key using RSA-PSS SHA-256, then encrypts the signed binary payload using the same hybrid scheme. The recipient supplies a trusted sender public key and verifies the signature before writing plaintext. `CANISHYB1` and `CANISHYB2` require their respective read methods; an unsigned file cannot satisfy the signed read method. CANIS does not supply or attest sender signing keys.
* **Decryption:** Only the wrapped AES key is sent to CANIS via `|decrypt`. File contents never leave the client.
* **Server storage (`CANISDB1`):** Registered key pairs are serialized in the `CANISDB1` binary store. The server encrypts the store with AES-GCM under `CANIS_SECRET_KEY` and writes it in the `CANISGCM1` encrypted payload format.

---

## Compatibility & Auditing
* Breaking wire changes are permitted under `CANISP/1` during pre-production development. Use client and server revisions that have been tested together.
* The first production-ready release establishes the protocol compatibility baseline. From that release onward, backward compatibility is guaranteed within a protocol version, and incompatible changes require a new CANISP version. Encrypted file and database format identifiers are versioned independently. See the [versioning policy](versioning.md).
* **Audit Logs (`io.canis.audit`):** Emits bounded key-value text lines for authentication, key operations, decryption outcomes, and rejected commands. See the [audit event schema](audit-schema.md) for fields, event matrix, examples, and operator responsibilities.
* **Log Exclusions & Limits:** Passwords, raw login lines, submitted usernames on failed authentication, private keys, payloads, raw paths, and exception messages are never logged by CANIS failure handling. Error records use fixed categories such as `storage_unavailable`, `internal_error`, and `decryption_failed`. Optional correlation IDs do not provide tamper evidence.
check service health and application logs around the event. Authentication and input categories indicate rejected client requests. CANIS intentionally omits exception details and filesystem paths from these records; operators should verify configured paths and permissions locally without copying secrets into logs or support tickets.

