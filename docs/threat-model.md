# CANIS Threat Model

CANIS is an internal key-recovery service for locally encrypted files within a single organization. The Java client fetches public keys, encrypts files locally, and sends only wrapped file keys to CANIS for decryption.

## 1. Scope & Assumptions

CANIS is **not** a cloud KMS, multi-tenant service, or hardware HSM. It assumes a trusted private network, host OS, infrastructure admins, and internal PKI.

* **What it protects against:** Accidental key leaks, misconfigured file permissions, unauthorized access by unprivileged local users/apps, long-lived private keys lingering in the JVM heap, and silent startup with untrusted or missing key material.
* **Out-of-scope threats:** Compromised host OS or root/Administrator access, untrusted multi-tenant environments, and compromised clients misusing keys bound to their own certificate CN (or encrypting files with other services' public keys).

## 2. Trust Boundaries & Access Control

* **Network & Transport:** Requires TLS 1.3 with Mutual TLS (mTLS) before accepting CANISP commands, followed by username/password authentication. Restrict access via network firewalls.
* **Per-Service Isolation (Certificate CN):** Every client certificate's Common Name (CN) must be a valid service name (`[A-Za-z0-9._-]{1,128}`).
  * **Shared reads (`|get`):** Any authenticated client can fetch any service's RSA public key to encrypt envelopes for that service.
  * **Strict ownership (`|set`, `|decrypt`, `|del`):** The target `serviceName` must exactly match the client certificate's CN, or CANIS rejects the command with `UNAUTHORIZED`.
* **Storage & Memory:** Active RSA private keys are stored in off-heap `MemorySegment` buffers (`OffHeapSecret`) and explicitly zeroized on deletion or shutdown, minimizing JVM heap exposure. On disk, anyone with access to both `db.dat` (`CANISDB1`) and `CANIS_SECRET_KEY` can extract all RSA private keys—store and back them up under separate access controls. Shared file storage holding encrypted envelopes (`CANISHYB1`/`CANISHYB2`) can be untrusted.

## 3. Service Key Rotation & Deletion

Because key ownership is locked to the client certificate's CN, rotating a service's 2048-bit RSA key requires one of two workflows:

1. **Zero-downtime rotation:** Issue a new client certificate with a new CN, create the new key via `|set`, re-encrypt active envelopes, and delete the old key using the previous certificate.
2. **Maintenance-window rotation:** Decrypt active envelopes, run `|del` and `|set` under the existing CN, and re-encrypt the envelopes.

*Note: `|del` removes the key from the active store and immediately zeroizes its off-heap memory segment. However, transient copies may briefly exist in the JVM heap during cryptographic operations, and historical backups or disk snapshots remain unaffected.*

## 4. Operational Controls

* **Master Key & Startup:** `CANIS_SECRET_KEY` is validated (ownership, permissions, no symlinks) before opening the TLS port. CANIS fails closed if the key or `db.dat` is missing or altered. See the [master key guide](master-key.md) and [operational recovery runbook](operational-recovery.md).
* **Auditing:** Security events are emitted to `stdout` via `io.canis.audit` without logging credentials, private keys, or payloads. See the [audit event schema](audit-schema.md).
