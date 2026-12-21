package io.canis.config;

import java.nio.file.Path;

public record Environment(
        String password,
        String username,
        int port,
        Path secretKeyPath,
        TlsConfiguration tls,
        int maxConnections,
        int acceptBacklog,
        int queueTimeoutMs,
        int socketTimeoutMs) {

    public Environment {

        if (maxConnections <= 0) {
            throw new IllegalArgumentException("maxConnections must be positive");
        }
        if (acceptBacklog <= 0) {
            throw new IllegalArgumentException("acceptBacklog must be positive");
        }
        if (queueTimeoutMs < 0) {
            throw new IllegalArgumentException("queueTimeoutMs must be non-negative");
        }
        if (socketTimeoutMs <= 0) {
            throw new IllegalArgumentException("socketTimeoutMs must be positive");
        }
    }
}
