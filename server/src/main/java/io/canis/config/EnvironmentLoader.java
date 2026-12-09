package io.canis.config;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;

public final class EnvironmentLoader {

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
        return new Environment(password, username, port, secretKeyPath, tls);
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
}
