# Local Development Quick Start

This guide builds CANIS, generates local mTLS certificates and a master key, starts the server, and tests the Java console client. **For local development only**—never reuse these passwords or commit generated files. See the [threat model](threat-model.md) for production requirements.

## Prerequisites

* **Java 25** (`java` and `keytool` on `PATH`)
* **Maven**
* **OpenSSL**

Run all commands below from the repository root:

```sh
java -version
mvn -version
keytool -help
openssl version
```

## 1. Build Server & Client

```sh
mvn clean verify
```

This builds the server JAR (`server/target/canis-jar-with-dependencies.jar`) and the matching client library (`client/target/client-2.0.0-SNAPSHOT.jar`).

## 2. Generate Local Credentials & Certificates

Store throwaway development credentials outside the repository (e.g., `~/.canis-dev`):

```sh
mkdir -p "$HOME/.canis-dev"
chmod 700 "$HOME/.canis-dev"
umask 077

# Generate Base64 AES master key
openssl rand -base64 32 > "$HOME/.canis-dev/master.key"
chmod 600 "$HOME/.canis-dev/master.key"

export CANIS_DEV_TLS_PASSWORD='local-development-only'

# Generate server (CN=localhost) and client (CN=quick-start-1) keystores
keytool -genkeypair -alias canis-server -keyalg RSA -keysize 2048 -validity 365 \
  -dname 'CN=localhost' -ext 'SAN=dns:localhost' \
  -keystore "$HOME/.canis-dev/server-identity.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -keypass "$CANIS_DEV_TLS_PASSWORD" -noprompt

keytool -genkeypair -alias canis-client -keyalg RSA -keysize 2048 -validity 365 \
  -dname 'CN=quick-start-1' \
  -keystore "$HOME/.canis-dev/client-identity.p12" -storetype PKCS12 \
  -storepass "$CANIS_DEV_TLS_PASSWORD" -keypass "$CANIS_DEV_TLS_PASSWORD" -noprompt

# Exchange public certificates into peer truststores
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

## 3. Configure & Start the Server

In a terminal at the repository root, export the server environment variables:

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

*(Optional settings: connection limits default to `CANIS_MAX_CONNECTIONS=64`, `CANIS_ACCEPT_BACKLOG=50`, `CANIS_QUEUE_TIMEOUT_MS=250`, `CANIS_SOCKET_TIMEOUT_MS=30000`—see [connection limits](connection-limits.md). Automatic snapshots default to `./backups` with `CANIS_BACKUP_RETENTION=20`—see [master-key guide](master-key.md)).*

Initialize `db.dat` once (refuses to overwrite existing files), then start the server:

```sh
java -jar server/target/canis-jar-with-dependencies.jar --init-db
java -jar server/target/canis-jar-with-dependencies.jar
```

## 4. Run the Java Client Console

In a second terminal at the repository root, configure and launch the console:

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

java -cp client/target/client-2.0.0-SNAPSHOT.jar io.canis.jpaw.JpawConsole
```

Run these commands at the `canis>` prompt:

```text
health
version
set quick-start-1
get quick-start-1
exit
```

* `set quick-start-1` succeeds because the client certificate CN (`quick-start-1`) matches the service name. Repeating `set` for an existing name returns an error instead of overwriting it.
* For programmatic file encryption, see the [client package guide](client-package.md#file-encryption-example) and [CANISP protocol reference](canisp-protocol.md).

## Troubleshooting

* **TLS handshake / hostname error:** Verify `server.cer` is in `client-trust.p12`, `client.cer` is in `server-trust.p12`, keystore passwords match, and the host is `localhost`.
* **Authentication failed:** `CANIS_USERNAME` and `CANIS_PASSWORD` must match in both terminals.
* **Database startup failure:** Ensure `CANIS_SECRET_KEY` points to the exact `master.key` used to create `db.dat`, and no `.canis-recovery` file is blocking startup. See [master-key.md](master-key.md) and [operational-recovery.md](operational-recovery.md).
* **Port already in use:** Stop any running CANIS instance or change both `CANIS_PORT` and `CANIS_SERVER_PORT`.
* **Connection closed immediately:** Server hit `CANIS_MAX_CONNECTIONS` and timed out (`CANIS_QUEUE_TIMEOUT_MS`). See [connection-limits.md](connection-limits.md).
