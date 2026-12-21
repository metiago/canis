# Operational audit events

CANIS emits one bounded key-value text line per event through the `io.canis.audit`
logger. The current emitter does not produce JSON, a schema version, or an event
timestamp. A log collector may add a timestamp. These records have no global sequence,
hash chain, signature, or tamper-evident guarantee.

## Fields

| Field | Current meaning |
| --- | --- |
| `event` | `authentication`, `key`, `decrypt`, or `command_rejected` |
| `op` | `login`, `set`, `get`, `del`, `decrypt`, `version`, `health`, or `unknown` |
| `result` | `success`, `failure`, or `rejected` |
| `identity` | Successful login: configured username. Post-login events: validated mTLS certificate CN. Failed login: fixed `unknown`. Unsafe or overlong values: `redacted`. |
| `key` | Validated service name where available; `none` when omitted. For `get`, this is the requested target service name. |
| `reason` | Fixed lowercase failure category, on failed or rejected events only. |
| `ip` | Numeric peer IP, or `unknown` if unavailable. |

The logger does not emit raw requests, submitted usernames on failed login, passwords,
private keys, payloads, paths, or exception messages. Identifiers containing control
characters or longer than 128 characters are redacted. Validated service names use
`[A-Za-z0-9._-]{1,128}`. The text format does not escape arbitrary identity characters,
so applications should not parse it as JSON or treat it as a stable machine schema.

## Event matrix

| Event | `event` / `op` / `result` | `reason` |
| --- | --- | --- |
| Login accepted | `authentication` / `login` / `success` | Absent |
| Login rejected | `authentication` / `login` / `failure` | `request_too_large`, `missing_login`, `invalid_login_format`, `invalid_credentials` |
| Key created | `key` / `set` / `success` | Absent |
| Public key returned | `key` / `get` / `success` | Absent |
| Public key missing | `key` / `get` / `failure` | `key_not_found` |
| Key deleted | `key` / `del` / `success` | Absent |
| Decrypt succeeded | `decrypt` / `decrypt` / `success` | Absent |
| Decrypt failed | `decrypt` / `decrypt` / `failure` | `invalid_input_format`, `key_not_found`, `decryption_failed` |
| Command rejected | `command_rejected` / known operation or `unknown` / `rejected` | `request_too_large`, `unknown_command`, `invalid_service_name`, `service_already_exists`, `rate_limit_exceeded`, `internal_error`, `storage_unavailable`, `unauthorized` |

Invalid service names never appear as `key`. Oversized requests have operation
`unknown` because the command is not parsed. Rate-limited requests carry the parsed
operation but use `key=none`. A duplicate `set` rejection carries its validated key
name. The current `del` command returns success even when no entry existed; its audit
event records successful command processing, not proof that a key was present.
`health` and `version` successes are not audited.

## Examples

```text
event=authentication op=login result=failure identity=unknown reason=invalid_credentials ip=192.0.2.10
event=key op=get result=success identity=app-a key=service-a ip=192.0.2.10
```

Audit events go to standard output. Deployments must collect them, set retention
according to local policy, and restrict access to logs and backups. Standard output
can be lost if collection is unavailable. Changes to the emitted text format require
updating consumers and this document together.
