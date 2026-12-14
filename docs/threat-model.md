# CANIS Threat Model

CANIS is an internal key-recovery service for locally encrypted files. The official Java client fetches public keys, encrypts files locally, and sends file keys to the server for decryption. CANIS stores RSA private keys and metadata; shared file storage never accesses plaintext.

## Scope & Security Objectives

CANIS is built for single-organization corporate environments. It is **not** a public cloud KMS, multi-tenant service, HSM, or Vault as a Service.

Its controls are designed to:
- Prevent accidental leaks of cryptographic material.
- Catch unsafe deployment or configuration errors.
- Block unauthorized access from non-privileged users and apps.
- Fail closed if required key material cannot be trusted.

Authenticated clients have isolated key ownership for key creation, decryption, and deletion. Public-key lookup remains shared across authenticated clients.

## Trusted Computing Base (TCB)

CANIS trusts the host OS, infrastructure administrators, deployment automation, the CANIS service account, and corporate IAM/PKI systems to act according to company policy.

**Deployment requirements:**
- Run on a managed host within a private corporate network.
- Use a dedicated service account and restricted access controls for keys, the database, and backups.
- Keep all parent directories of the master key and database under trusted administrative control.
- Admit only applications with client certificates whose Common Name (CN) is a valid service name under `ServiceNameValidator` rules.

## Out-of-Scope Threats

CANIS does not protect against:
- Compromised OS, deployment pipelines, or root/Administrator access.
- Memory extraction attacks (no HSM-level isolation).
- Multi-tenant or zero-trust environments.
- Compromised clients using valid credentials to misuse keys owned by their certificate CN. A compromised client can still retrieve any stored public key for encryption workflows.

## Trust Boundaries

- **Server & Storage:** Located inside the TCB. Anyone who obtains both the `CANISDB1` database and the master-key file can recover all stored private keys. Store and back them up under separate access controls.
- **Network:** Requires TLS 1.3 with mutual certificate validation (client and server) before processing the internal CANISP protocol. Restrict network access via corporate firewall/network rules.
- **Applications:** Clients authenticate with username/password after the mutual TLS handshake. The CN from the verified client certificate becomes the session `serviceIdentity`. Use the official `client` Maven artifact rather than calling CANISP directly.
- **Shared Filesystems:** Safe on untrusted storage as long as file envelopes remain encrypted at rest.

## Client Admission & Access Control

CANIS binds each authenticated session to the Common Name (CN) in its verified client TLS certificate. The CN must pass `ServiceNameValidator` rules. For `|set`, `|decrypt`, and `|del`, the requested `serviceName` must exactly equal that CN; otherwise CANIS rejects the command with `UNAUTHORIZED`.

Authenticated clients may use `|get <serviceName>` to retrieve any service's public key. This shared lookup supports asymmetric encryption workflows where one application encrypts a file key for another service. It does not grant permission to create, decrypt, or delete that service's key. Key ownership uses exact name matching and does not change the `KeyValueStore` or `db.dat` schema.

## Client Commands

- `|set serviceName`: Creates a 2048-bit RSA key pair if the name is unused (fails if it already exists).
- `|get serviceName` retrieves the Base64-encoded RSA public key for the exact service name. This is the sole public-key lookup command and requires an authenticated session.
- `|decrypt serviceName payload`: Decrypts a payload (e.g., a file key) using the server-side private key. Never exposes the private key.
- `|del serviceName`: Deletes the active key.

**Key Rotation & Deletion:** Because key names are strictly bound to the client certificate's Common Name (CN), rotating a key requires either issuing a new client certificate with a new CN (creating the new key, re-encrypting active envelopes, and deleting the old key with the previous certificate) or performing an in-place replacement during a maintenance window (decrypting active envelopes, running `|del` and `|set` under the same CN, and re-encrypting the envelopes). Deleting a key does not purge it from JVM memory, backups, snapshots, or disk history.

## Master Key & Recovery

- **Master Key (`CANIS_SECRET_KEY`):** Points to the AES key file that encrypts the database. CANIS validates and loads it before opening the TLS listener. Startup aborts if the file is missing, malformed, a symlink, or has insecure permissions on the file or its immediate parent directory.
- **Database Startup & Failure:** CANIS requires an existing, explicitly initialized database on startup. If the database goes missing or changes at runtime, CANIS enters a recovery-required state instead of creating a blank store.
- **Backups:** Back up the encrypted database and master key under separate access controls. Never back up plaintext keys. Verify backups by loading them and decrypting a test envelope.

## Audit Logs

The `io.canis.audit` logger records authentication attempts, key operations, decrypt outcomes, and rejected commands.
- **Logged:** Authenticated credential identity (generic label on failed logins), validated key names, remote IP addresses, and fixed failure reasons.
- **Never Logged:** Passwords, raw login commands, private keys, or encrypted/decrypted payloads.
- **Schema and operations:** See the [audit event schema](audit-schema.md). Operators must collect audit output and set retention and access controls for their environment; the records have no tamper-evident integrity guarantee.
