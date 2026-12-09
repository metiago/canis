# Operational audit event schema

CANIS emits one JSON object per line through the `io.canis.audit` logger. This is an operational record, not a tamper-evident ledger. It has no global sequence, hash chain, signature, or compliance anchor. Audit schema version `1` is independent of CANISP and Maven versions.

## Fields

| Field | Format | Presence |
| --- | --- | --- |
| `schemaVersion` | Integer `1` | Always |
| `timestamp` | UTC ISO-8601 instant, such as `2026-12-05T12:00:00Z` | Always |
| `eventType` | `authentication`, `key`, `decrypt`, `command_rejected` | Always |
| `operation` | `login`, `set`, `get`, `del`, `decrypt`, `version`, `health`, `unknown` | Always |
| `result` | `success`, `failure`, `rejected` | Always |
| `authIdentity` | Authenticated username, at most 128 characters; invalid or control-bearing values become `redacted` | Successful login and post-login events only |
| `unverifiedIdentity` | Fixed value `unknown`; never a submitted username | Failed login only |
| `keyName` | Validated service name matching `[A-Za-z0-9._-]{1,128}` | Key events, and decrypt or rejected commands when the name was validated |
| `failureCategory` | One fixed value from the matrix below | Failed or rejected events only |
| `correlationId` | Lowercase canonical UUID | Optional; current emitters omit it |
| `remoteIp` | Numeric peer IP address, or `unknown` if unavailable | Always |

Absent optional fields are omitted. JSON string escaping applies to all string fields. Event factories accept fixed operations and failure categories; raw requests, submitted usernames on failed login, exception messages, passwords, private keys, and encrypted or decrypted payloads never enter event fields. The emitter redacts authenticated identities containing control characters or exceeding 128 characters. Do not interpret `unverifiedIdentity` as an authenticated principal.

## Event matrix

`authIdentity` is required for every row except failed login. `remoteIp`, `timestamp`, `schemaVersion`, `eventType`, `operation`, and `result` are always required.

| Event | `eventType` / `operation` / `result` | `keyName` | `failureCategory` |
| --- | --- | --- | --- |
| Login accepted | `authentication` / `login` / `success` | Absent | Absent |
| Login rejected | `authentication` / `login` / `failure` | Absent | `request_too_large`, `missing_login`, `invalid_login_format`, `invalid_credentials` |
| Key created | `key` / `set` / `success` | Required | Absent |
| Public key returned | `key` / `get` / `success` | Required | Absent |
| Public key missing | `key` / `get` / `failure` | Required | `key_not_found` |
| Key deleted | `key` / `del` / `success` | Required | Absent |
| Decrypt succeeded | `decrypt` / `decrypt` / `success` | Required | Absent |
| Decrypt failed | `decrypt` / `decrypt` / `failure` | Required once validated | `invalid_input_format`, `key_not_found`, `decryption_failed` |
| Command rejected | `command_rejected` / known operation or `unknown` / `rejected` | Optional, only if validated | `request_too_large`, `unknown_command`, `invalid_service_name`, `service_already_exists`, `rate_limit_exceeded`, `internal_error`, `storage_unavailable` |

Invalid service names never appear in `keyName`. Oversized requests have operation `unknown` because the command is not parsed. Rate-limited requests carry the parsed operation but omit `keyName`. A duplicate `set` rejection carries its validated key name. The current `del` command returns success even when no entry existed; its audit event records successful command processing, not proof that a key was present. `health` and `version` successes are not audited.

## Examples

```json
{"schemaVersion":1,"timestamp":"2026-12-05T12:00:00Z","eventType":"authentication","operation":"login","result":"failure","unverifiedIdentity":"unknown","failureCategory":"invalid_credentials","remoteIp":"192.0.2.10"}
{"schemaVersion":1,"timestamp":"2026-12-05T12:00:01Z","eventType":"decrypt","operation":"decrypt","result":"success","authIdentity":"app-a","keyName":"service-a","remoteIp":"192.0.2.10"}
```

## Compatibility and operations

Within schema version `1`, field names and value meanings stay stable. Readers should ignore unknown fields and treat absent optional fields as absent. New optional fields or fixed category values can be added within version `1`; removing or renaming fields, changing meanings, or making an optional field mandatory requires a new schema version and migration notes. A correlation ID, if supplied in a future flow, only groups records and offers no integrity guarantee.

Audit events currently go to standard output as JSON lines. Deployments must collect them, set retention according to local policy, restrict read and write access to logs, and protect their storage and backups. Standard output can be lost if collection is unavailable. CANIS does not guarantee delivery or tamper evidence. The new fixed failure categories do not alter existing fields or meanings; readers should treat these categories as bounded values and tolerate additions.
