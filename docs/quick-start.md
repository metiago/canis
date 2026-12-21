# Local development quick start

This guide builds CANIS, creates local development credentials and TLS certificates, starts the
server, and checks the Java client against it. The generated credentials and certificates are for
local development only. Do not use these example passwords, store these files in source control,
or use this setup for a production deployment. For the security assumptions and deployment
requirements, read the [threat model](threat-model.md).

## Prerequisites

- Java 25 (both `java` and `keytool` on `PATH`)
- Maven
- OpenSSL, for generating the database master key

Run the following commands from the repository root unless a step says otherwise. Check the
active Java version first:

```sh
java -version
mvn -version
keytool -help
openssl version
```

## Build the server and client

Build and verify both Maven modules from the same checkout:

```sh
mvn clean verify
```

The server executable is `server/target/canis-jar-with-dependencies.jar`; the client library is
`client/target/client-2.0.0-SNAPSHOT.jar`. The client has its own version, so use the JAR built
here with this server checkout rather than an older published client.

## Generate local credentials and certificates

Keep generated material outside the repository. This example uses `~/.canis-dev`, with private
permissions. The PKCS#12 passwords below are intentionally simple for a throwaway local setup;
choose protected secrets and storage for real deployments.

```sh
mkdir -p "$HOME/.canis-dev"
chmod 700 "$HOME/.canis-dev"
umask 077

# The server reads a Base64-encoded AES key from this file.
openssl rand -base64 32 > "$HOME/.canis-dev/master.key"
chmod 600 "$HOME/.canis-dev/master.key"

export CANIS_DEV_TLS_PASSWORD='local-development-only'

# Create separate server and client identities. The server certificate must cover
# localhost because the client verifies the server hostname.
keytool -genkeypair -alias canis-server -keyalg RSA -keysize 2048 -validity 365 \
  -dname 'CN=localhost' -ext 'SAN=dns:localhost' \
  -keystore "$HOME/.canis-dev/server-identity.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -keypass "$CANIS_DEV_TLS_PASSWORD" -noprompt

keytool -genkeypair -alias canis-client -keyalg RSA -keysize 2048 -validity 365 \
  -dname 'CN=quick-start-1' \
  -keystore "$HOME/.canis-dev/client-identity.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -keypass "$CANIS_DEV_TLS_PASSWORD" -noprompt

# Export each public certificate, then trust the peer certificate on the other side.
keytool -exportcert -alias canis-server \
  -keystore "$HOME/.canis-dev/server-identity.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -file "$HOME/.canis-dev/server.cer"
keytool -exportcert -alias canis-client \
  -keystore "$HOME/.canis-dev/client-identity.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -file "$HOME/.canis-dev/client.cer"

keytool -importcert -alias canis-client -file "$HOME/.canis-dev/client.cer" \
  -keystore "$HOME/.canis-dev/server-trust.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -noprompt
keytool -importcert -alias canis-server -file "$HOME/.canis-dev/server.cer" \
  -keystore "$HOME/.canis-dev/client-trust.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -noprompt
```

The server identity store contains its private key and certificate; the server truststore admits
the client certificate. The client identity store contains its private key and certificate; the
client truststore trusts the server certificate. CANIS also requires username/password login
after the mutual TLS handshake, so configure the same application credentials in both processes.

## Configure and start the server

In a server terminal, from the repository root, export the server settings:

```sh
export CANIS_DEV_TLS_PASSWORD='local-development-only'
export CANIS_USERNAME=localdev
export CANIS_PASSWORD='local-development-login-only'
export CANIS_PORT=3307
export CANIS_SECRET_KEY="$HOME/.canis-dev/master.key"
export CANIS_TLS_KEYSTORE="$HOME/.canis-dev/server-identity.p12"
export CANIS_TLS_KEYSTORE_PASSWORD="$CANIS_DEV_TLS_PASSWORD"
export CANIS_TLS_TRUSTSTORE="$HOME/.canis-dev/server-trust.p12"
export CANIS_TLS_TRUSTSTORE_PASSWORD="$CANIS_DEV_TLS_PASSWORD"
```

The server also accepts optional connection-limit settings (`CANIS_MAX_CONNECTIONS=64`,
`CANIS_ACCEPT_BACKLOG=50`, `CANIS_QUEUE_TIMEOUT_MS=250`, and `CANIS_SOCKET_TIMEOUT_MS=30000`).
They default automatically for local development; see [connection limits](connection-limits.md)
for sizing, overload signals, and network hardening guidance.


Initialize the database as a separate step. A successful initialization prints
`CANIS database explicitly initialized` and creates `db.dat` in the current working directory.
Confirm the file exists before starting the server:

```sh
java -jar server/target/canis-jar-with-dependencies.jar --init-db
ls -l db.dat
```

Then start the service in the same repository-root terminal:

```sh
java -jar server/target/canis-jar-with-dependencies.jar
```

The database is created as `db.dat` in the current working directory, so keep this terminal in
the repository root. CANIS does not create a database during normal startup. If initialization
does not print its success message or `ls` cannot find `db.dat`, stop and resolve that first; the
server will fail with a database startup error. Initialization refuses to overwrite an existing
database. For a fresh database, stop the server and move the old local database aside before
initializing again; never replace the master key while keeping a database encrypted with the old
one.

## Run the Java client console

In a second terminal, from the repository root, set the matching login credentials and client TLS
stores:

```sh
export CANIS_DEV_TLS_PASSWORD='local-development-only'
export CANIS_SERVER_HOST=localhost
export CANIS_SERVER_PORT=3307
export CANIS_USERNAME=localdev
export CANIS_PASSWORD='local-development-login-only'
export CANIS_CLIENT_TLS_KEYSTORE="$HOME/.canis-dev/client-identity.p12"
export CANIS_CLIENT_TLS_KEYSTORE_PASSWORD="$CANIS_DEV_TLS_PASSWORD"
export CANIS_CLIENT_TLS_TRUSTSTORE="$HOME/.canis-dev/client-trust.p12"
export CANIS_CLIENT_TLS_TRUSTSTORE_PASSWORD="$CANIS_DEV_TLS_PASSWORD"
```

The client module is a library with a console entry point, rather than an executable `-jar`.
Launch the console from the repository root using the built client JAR on the classpath:

```sh
java -cp client/target/client-2.0.0-SNAPSHOT.jar io.canis.jpaw.JpawConsole
```

At the `canis>` prompt, try these commands:

```text
health
version
set quick-start-1
get quick-start-1
exit
```

The client certificate CN is `quick-start-1`, so `set quick-start-1` matches its key ownership identity. For other names, the `set <serviceName>` value must exactly match the client certificate CN; certificate CNs must follow CANIS service-name rules.

Expected results are `OK` for health and set, `CANISP/1` for version, and a Base64 public key
for get. Choose a different valid service name, such as `quick-start-2`, if you repeat the set
command; existing names are not overwritten. The console exercises the CANIS command interface.
Applications that need file encryption can use `JpawClient` and `EnvelopeCryptographer` from
the client library; see the [client package guide](client-package.md#file-encryption-example).

## Troubleshooting

- **TLS handshake or hostname error:** Confirm the client truststore contains `server.cer`, the
  server truststore contains `client.cer`, the identity paths point to the matching stores, all
  store passwords match, and the server is addressed as `localhost`.
- **Authentication failed:** `CANIS_USERNAME` and `CANIS_PASSWORD` must match in both terminals.
- **Missing configuration:** Recheck the required variables in [client configuration](client-package.md#configuration)
  and the server settings above.
- **Database startup failure:** Check that `CANIS_SECRET_KEY` points to the same master key used
  to initialize `db.dat`. See the [master-key guide](master-key.md) and
  [recovery runbook](operational-recovery.md).
- **Port already in use:** Stop the other local server or choose another `CANIS_PORT` and use
  the same value for `CANIS_SERVER_PORT`.
- **Connection closed immediately during handshake:** The server may have reached
  `CANIS_MAX_CONNECTIONS` and timed out waiting for a slot (`CANIS_QUEUE_TIMEOUT_MS`). Check
  server logs for `Connection limit reached` warnings or see
  [connection limits](connection-limits.md).

For command and response details, see the [CANISP protocol reference](canisp-protocol.md).
