# Versioning and releases

| Component | Current development version | Release tag example |
| --- | --- | --- |
| Maven parent `io.canis:canis` and server `io.canis:server` | `0.1.1-SNAPSHOT` | `v0.1.1` |
| Java client `io.canis:client` | `2.0.0-SNAPSHOT` | `client-v2.0.0` |
| Wire protocol | `CANISP/1` | |
| Encrypted file envelope | `CANISHYB1` | |
| Encrypted database | `CANISDB1` | |
| Internal encrypted payload | `CANISGCM1` | |

The server inherits the parent project's version and follows the same release
schedule. The Java client declares its own version. The root POM's
`canis.client.version` tracks the client used by server tests. Update this property
when the client version changes so the Maven reactor uses the client from the same
checkout. The server uses that dependency only in tests.

## Semantic Versioning

CANIS follows [Semantic Versioning 2.0.0](https://semver.org/) for both Maven artifacts.

- **Major** releases change a supported public contract incompatibly. For the client,
  this includes source or binary API changes, newly mandatory configuration, and a
  raised minimum Java version. For the server, this includes incompatible changes to
  supported deployment and interoperability contracts after the `1.0.0` baseline.
- **Minor** releases add backward-compatible functionality or deprecate a supported
  feature. While the server is in `0.x` initial development, a minor release may
  contain incompatible changes. Each such change requires migration notes.
- **Patch** releases deliver backward-compatible fixes. Existing clients and
  configurations should continue to work within the compatibility documented for
  that release line.

A `-SNAPSHOT` version identifies mutable development builds for the next planned
release. The release workflows accept `MAJOR.MINOR.PATCH` and explicit prereleases
ending in `-alpha.N`, `-beta.N`, or `-rc.N`. Stable release versions are immutable.
Publish a new version to deliver a correction.

## Protocol and file format compatibility

CANIS is in pre-production development. Breaking wire changes are permitted under
`CANISP/1` during this period. The server reports `CANISP/1` through the `|version`
command. Use client and server revisions that have been tested together while the
protocol is evolving. See the [protocol reference](canisp-protocol.md) for the
current wire behavior.

The current snapshots use `|get` as the sole public key lookup command. Its wire
payload is `|s><base64-encoded-public-key>`, and the Java client exposes
`PublicKey get(String serviceName) throws IOException`. The wire identifier
remains `CANISP/1` during pre-production. Existing encrypted files and databases
are compatible with this lookup change.

The first production-ready release establishes the protocol compatibility baseline.
From that release onward, backward compatibility is guaranteed within each protocol
version, and incompatible wire changes require a new CANISP version.

The wire protocol, encrypted file envelope (`CANISHYB1`), encrypted database
format (`CANISDB1`), and internal encrypted payload format (`CANISGCM1`) have
independent identifiers and can evolve independently of Maven artifact releases.
An incompatible envelope layout requires a new envelope identifier and a documented
plan for reading or migrating existing files.

## Tested client and server compatibility

| Client | Server | Status |
| --- | --- | --- |
| `2.0.0-SNAPSHOT` | `0.1.1-SNAPSHOT` from the same checkout | Covered by the reactor's server integration tests using mutual TLS and file encryption and recovery. |
| `1.0.8` | `0.1.1-SNAPSHOT` | Incompatible transport. The published client opens a plaintext socket and the current server requires mutual TLS 1.3. |
| `2.0.0` | To be recorded for the release | Planned stable client version. |

For each release, record the client and server versions tested together, supported
wire and envelope versions, Java requirements, and any configuration or migration
steps. A matching protocol identifier alone does not establish interoperability.

### Changes since the published client `1.0.8`

The comparison uses the [published `1.0.8` JAR and POM](https://github.com/metiago/canis-client/packages/2344030)
and the current client source. The following existing changes justify the next
client major version.

- The minimum runtime moves from Java 17 (class-file version 61) to Java 25
  (class-file version 69).
- `JpawClient` now requires mutual TLS 1.3 with hostname verification. Its default
  configuration requires a PKCS#12 client identity store and server truststore,
  plus their passwords. Configure the four `CANIS_CLIENT_TLS_*` variables from the
  [client guide](client-package.md#configuration) or supply a `TlsConfiguration`
  through `JpawClient(Environment)`.
- `Environment` is now an immutable record with a required TLS configuration.
  Its old four-argument constructor, bean getters, and setters were removed.
- Public key lookup returns a `java.security.PublicKey` directly. The client
  `Entry` type was removed.
- The client-wide `list()` operation and its array response parser were removed.

## Publishing

Use Java 25 and verify the complete reactor before tagging either component.
Record compatibility on the release commit. When issuing a prerelease, include its
suffix in the release version and tag. GitHub requires each manually dispatched
workflow to exist on the default branch before it can run against a tag.

### Server and parent

1. On the reviewed release commit, replace the root POM's snapshot version with
   the desired release version. Update the parent references in `server/pom.xml`
   and `client/pom.xml` to match. Keep the Java client artifact version on its own
   schedule.
2. After successful validation, push the matching annotated `v` tag and dispatch
   `CANIS Server Release` on it. For the future `0.1.1` release, the commands are

   ```sh
   git tag -a v0.1.1 -m "CANIS server 0.1.1"
   git push origin refs/tags/v0.1.1
   gh workflow run release.yml --ref v0.1.1
   ```

3. Confirm the GitHub Release has the versioned executable server JAR, tracked
   source archive, and SHA-256 checksums. Release notes are based on server and
   project changes since the previous reachable server tag, when one exists.
   Stable server releases are eligible to become the latest GitHub Release.
   Advance the parent and server to their next development version on `develop`.

### Java client

Follow the [client publishing guide](client-package-deploy.md) to tag and publish
the client independently. Maven builds the client from the checked-out parent.
Its installed and deployed consumer POM is flattened, so consumers resolve the
library without downloading `io.canis:canis`. A stable client can be published
while the server and source parent are on a snapshot. Existing `1.x` packages
retain their original metadata. The published `1.0.8` POM still requires
`io.canis:canis:1.0-SNAPSHOT`.
