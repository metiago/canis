package io.canis.config;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;

public final class EnvironmentLoader {

    public static final int DEFAULT_MAX_CONNECTIONS = 64;
    public static final int DEFAULT_ACCEPT_BACKLOG = 50;
    public static final int DEFAULT_QUEUE_TIMEOUT_MS = 250;
    public static final int DEFAULT_SOCKET_TIMEOUT_MS = 30_000;

    private EnvironmentLoader() {}

    public static Environment loadEnvironment() {
        return loadEnvironment(System.getenv());
    }

    static Environment loadEnvironment(Map<String, String> environment) {
        String username = require(environment, "CANIS_USERNAME");
        String password = require(environment, "CANIS_PASSWORD");
        Path secretKeyPath = parsePath(require(environment, "CANIS_SECRET_KEY"), "master key");
        int port = parsePort(require(environment, "CANIS_PORT"));
        TlsConfiguration tls = new TlsConfiguration(
                parsePath(require(environment, "CANIS_TLS_KEYSTORE"), "TLS store"),
                require(environment, "CANIS_TLS_KEYSTORE_PASSWORD"),
                parsePath(require(environment, "CANIS_TLS_TRUSTSTORE"), "TLS store"),
                require(environment, "CANIS_TLS_TRUSTSTORE_PASSWORD"));

        int maxConnections = parsePositiveInt(environment, "CANIS_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS);
        int acceptBacklog = parsePositiveInt(environment, "CANIS_ACCEPT_BACKLOG", DEFAULT_ACCEPT_BACKLOG);
        int queueTimeoutMs = parseNonNegativeInt(environment, "CANIS_QUEUE_TIMEOUT_MS", DEFAULT_QUEUE_TIMEOUT_MS);
        int socketTimeoutMs = parsePositiveInt(environment, "CANIS_SOCKET_TIMEOUT_MS", DEFAULT_SOCKET_TIMEOUT_MS);

        return new Environment(
                password,
                username,
                port,
                secretKeyPath,
                tls,
                maxConnections,
                acceptBacklog,
                queueTimeoutMs,
                socketTimeoutMs);
    }

    private static Path parsePath(String value, String label) {
        try {
            return Path.of(value);
        } catch (InvalidPathException e) {
            throw new IllegalStateException("Invalid " + label + " path");
        }
    }

    private static String require(Map<String, String> environment, String name) {
        String value = environment.get(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Environment variable " + name + " is not set.");
        }
        return value;
    }

    private static int parsePort(String portEnv) {
        try {
            int port = Integer.parseInt(portEnv);
            if (port < 1 || port > 65535) {
                throw new IllegalStateException("Invalid port number; expected a value between 1 and 65535.");
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalStateException("Invalid port number; expected a numeric value.");
        }
    }

    private static int parsePositiveInt(Map<String, String> environment, String name, int defaultValue) {
        String raw = environment.get(name);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            int value = Integer.parseInt(raw.trim());
            if (value <= 0) {
                throw new IllegalStateException("Invalid " + name + "; expected a positive integer.");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IllegalStateException("Invalid " + name + "; expected a numeric value.");
        }
    }

    private static int parseNonNegativeInt(Map<String, String> environment, String name, int defaultValue) {
        String raw = environment.get(name);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            int value = Integer.parseInt(raw.trim());
            if (value < 0) {
                throw new IllegalStateException("Invalid " + name + "; expected a non-negative integer.");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IllegalStateException("Invalid " + name + "; expected a numeric value.");
        }
    }
}
