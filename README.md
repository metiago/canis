# CANIS

CANIS is key-recovery service and client for asynchronous encrypted-file exchange between Java services. A producer retrieves the registered RSA public key with `|get`, encrypts the file locally, and publishes the encrypted file to shared storage.

CANIS is intended for organization-managed corporate environments with trusted host
administrators, deployment automation, service accounts, and identity systems. It is not a public cloud KMS, multi-tenant service, HSM, or Vault as a Service. See the
[threat model](docs/threat-model.md) before deployment.

CANIS operates within a shared trust domain. Any authenticated CANIS client may request
operations involving any stored service key. Service names and key names are identifiers, not
authorization boundaries. Different TLS certificates do not isolate clients, and different
usernames do not grant different authorization scopes. CANIS does not provide per-key
authorization or client isolation. If applications require independent authorization domains,
separate CANIS deployments should be used. See the [threat model](docs/threat-model.md).

Use a dedicated service account, protected master-key and database paths, corporate PKI, and
restricted network access. Master-key file checks detect unsafe configuration and fail closed;
they do not defend against a privileged host administrator or compromised operating system.
Rotate certificates before expiry. See the [master-key guide](docs/master-key.md) for exact
loader checks and deployment responsibilities. Report suspected vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).
For database or master-key recovery, follow the [operational recovery runbook](docs/operational-recovery.md).

## Documentation
- [Quick Start](docs/quick-start.md)
- [Threat Model](docs/threat-model.md)
- [CANISP Protocol](docs/canisp-protocol.md)
- [Master Key Guide](docs/master-key.md)
- [Operational Recovery Runbook](docs/operational-recovery.md)
- [Java Client Package](docs/client-package.md)
- [Client Deployment Guide](docs/client-package-deploy.md)
- [Versioning and Releases](docs/versioning.md)



