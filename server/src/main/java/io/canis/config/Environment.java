package io.canis.config;

import java.nio.file.Path;

public record Environment(String password, String username, int port, Path secretKeyPath, TlsConfiguration tls) {}
