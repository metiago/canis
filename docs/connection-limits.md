# Connection Limits & Overload Protection

CANIS bounds concurrent TLS sessions and pending TCP connections to prevent memory, file-descriptor, and database contention spikes caused by misbehaving internal clients or sudden traffic bursts.

## Configuration

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `CANIS_MAX_CONNECTIONS` | `64` | Maximum concurrent active TLS sessions admitted by `ConnectionLimiter`. |
| `CANIS_ACCEPT_BACKLOG` | `50` | OS-level TCP listen queue depth passed to `ServerSocket.bind()`. |
| `CANIS_QUEUE_TIMEOUT_MS` | `250` | Maximum time (ms) an accepted socket waits for a free connection permit before being dropped. |
| `CANIS_SOCKET_TIMEOUT_MS` | `30000` | Socket read and TLS handshake timeout (`SO_TIMEOUT`, ms) to prevent stalled clients from pinning permits. |

## Behavior Under Saturation

1. **Admission Gate:** Immediately after `accept()`, the server attempts to acquire a permit from `ConnectionLimiter` within `CANIS_QUEUE_TIMEOUT_MS`.
2. **Fail-Fast Rejection:** If all `CANIS_MAX_CONNECTIONS` permits remain occupied after the queue timeout expires, the raw TCP socket is closed immediately **before** performing the TLS 1.3 handshake or allocating session buffers. No internal diagnostics are sent to the client.
3. **Recovery:** Once active clients finish or time out (`CANIS_SOCKET_TIMEOUT_MS`), permits are automatically released and normal admission resumes without manual intervention.

## Sizing Guidance

* **Small / Single-Team Deployments (default):** `CANIS_MAX_CONNECTIONS=64`, `CANIS_ACCEPT_BACKLOG=50` supports bursty batch jobs while keeping TLS buffer overhead low (~128 MB worst-case heap/native buffer footprint).
* **High-Concurrency Internal Clusters:** Increase `CANIS_MAX_CONNECTIONS` to `128–256` alongside matching OS file descriptor limits (`ulimit -n` >= `4096`). Keep `CANIS_QUEUE_TIMEOUT_MS` low (`100–500 ms`) so clients fail fast and retry with backoff rather than stalling the accept loop.

## Overload Signals

* **Throttled Warning Log:** When excess connections are dropped, CANIS logs a rate-limited warning at most once every 5 seconds:
  `Connection limit reached (maxConnections=...); rejecting excess connections (totalRejected=...)`
* **Counters:** `ConnectionLimiter` tracks `activeConnections()` and `rejectedConnections()` for operational inspection.

## Operator Network Responsibilities

Per the [CANIS Threat Model](threat-model.md), application-level connection limits protect against accidental internal overload—not public-internet DDoS attacks. Operators remain responsible for:

* Restricting network ingress to trusted corporate subnets via host firewalls, security groups, or network policies.
* Enforcing OS-level TCP SYN backlog and file-descriptor (`nofile`) limits appropriate for the host.
