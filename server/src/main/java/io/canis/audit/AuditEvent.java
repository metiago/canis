package io.canis.audit;

import io.canis.protocol.ServiceNameValidator;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** A versioned operational audit record. */
public record AuditEvent(
        int schemaVersion,
        Instant timestamp,
        EventType eventType,
        Operation operation,
        Result result,
        String authIdentity,
        String unverifiedIdentity,
        String keyName,
        FailureCategory failureCategory,
        String correlationId,
        String remoteIp) {

    public static final int SCHEMA_VERSION = 1;
    private static final String UNKNOWN = "unknown";
    private static final Logger AUDIT = LoggerFactory.getLogger("io.canis.audit");

    public enum EventType {
        AUTHENTICATION("authentication"),
        KEY("key"),
        DECRYPT("decrypt"),
        COMMAND_REJECTED("command_rejected");
        private final String value;

        EventType(String value) {
            this.value = value;
        }
    }

    public enum Operation {
        LOGIN("login"),
        SET("set"),
        GET("get"),
        DELETE("del"),
        DECRYPT("decrypt"),
        VERSION("version"),
        HEALTH("health"),
        UNKNOWN("unknown");
        private final String value;

        Operation(String value) {
            this.value = value;
        }
    }

    public enum Result {
        SUCCESS("success"),
        FAILURE("failure"),
        REJECTED("rejected");
        private final String value;

        Result(String value) {
            this.value = value;
        }
    }

    public enum FailureCategory {
        REQUEST_TOO_LARGE("request_too_large"),
        MISSING_LOGIN("missing_login"),
        INVALID_LOGIN_FORMAT("invalid_login_format"),
        INVALID_CREDENTIALS("invalid_credentials"),
        UNKNOWN_COMMAND("unknown_command"),
        INVALID_SERVICE_NAME("invalid_service_name"),
        SERVICE_ALREADY_EXISTS("service_already_exists"),
        KEY_NOT_FOUND("key_not_found"),
        INVALID_INPUT_FORMAT("invalid_input_format"),
        DECRYPTION_FAILED("decryption_failed"),
        RATE_LIMIT_EXCEEDED("rate_limit_exceeded"),
        INTERNAL_ERROR("internal_error"),
        STORAGE_UNAVAILABLE("storage_unavailable"),
        UNAUTHORIZED("unauthorized");
        private final String value;

        FailureCategory(String value) {
            this.value = value;
        }
    }

    public AuditEvent {
        if (schemaVersion != SCHEMA_VERSION) throw new IllegalArgumentException("Unsupported audit schema version");
        Objects.requireNonNull(timestamp, "timestamp");
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(operation, "operation");
        Objects.requireNonNull(result, "result");
        if ((failureCategory == null) != (result == Result.SUCCESS)) {
            throw new IllegalArgumentException("Failure category must match result");
        }
        if (eventType == EventType.AUTHENTICATION) {
            if (operation != Operation.LOGIN
                    || (authIdentity == null) == (unverifiedIdentity == null)
                    || (result == Result.SUCCESS) != (authIdentity != null)) {
                throw new IllegalArgumentException("Authentication identity is ambiguous");
            }
        } else if (authIdentity == null || unverifiedIdentity != null) {
            throw new IllegalArgumentException("Commands require an authenticated identity");
        }
        if (authIdentity != null && !isSafeIdentity(authIdentity)) {
            throw new IllegalArgumentException("Invalid authenticated identity");
        }
        if (unverifiedIdentity != null && !UNKNOWN.equals(unverifiedIdentity)) {
            throw new IllegalArgumentException("Failed-login identity must be generic");
        }
        if (keyName != null && !ServiceNameValidator.isValid(keyName)) {
            throw new IllegalArgumentException("Audit key name must be validated");
        }
        if (eventType == EventType.KEY && keyName == null) {
            throw new IllegalArgumentException("Key event requires a key name");
        }
        if (eventType == EventType.AUTHENTICATION && keyName != null
                || eventType == EventType.DECRYPT && operation != Operation.DECRYPT
                || eventType == EventType.KEY
                        && operation != Operation.SET
                        && operation != Operation.GET
                        && operation != Operation.DELETE
                || eventType == EventType.COMMAND_REJECTED && result != Result.REJECTED
                || eventType != EventType.COMMAND_REJECTED && result == Result.REJECTED) {
            throw new IllegalArgumentException("Unsupported audit event combination");
        }
        if (eventType == EventType.KEY
                && result == Result.FAILURE
                && (operation != Operation.GET || failureCategory != FailureCategory.KEY_NOT_FOUND)) {
            throw new IllegalArgumentException("Unsupported key failure");
        }
        if (eventType == EventType.DECRYPT
                && ((failureCategory == FailureCategory.INVALID_INPUT_FORMAT) != (keyName == null)
                        || result == Result.SUCCESS && keyName == null)) {
            throw new IllegalArgumentException("Decrypt key name does not match result");
        }
        if (eventType == EventType.COMMAND_REJECTED
                && ((failureCategory == FailureCategory.SERVICE_ALREADY_EXISTS) != (keyName != null)
                        || failureCategory == FailureCategory.SERVICE_ALREADY_EXISTS && operation != Operation.SET)) {
            throw new IllegalArgumentException("Rejected command key name does not match category");
        }
        if (correlationId != null && !UUID.fromString(correlationId).toString().equals(correlationId)) {
            throw new IllegalArgumentException("Correlation ID must be a canonical UUID");
        }
        if (remoteIp == null || remoteIp.length() > 64 || !remoteIp.matches("[A-Za-z0-9:.%_-]+")) {
            throw new IllegalArgumentException("Invalid remote IP");
        }
    }

    public static void authenticationSucceeded(String identity, SocketAddress remote) {
        emit(EventType.AUTHENTICATION, Operation.LOGIN, Result.SUCCESS, identity, null, null, null, remote);
    }

    public static void authenticationFailed(SocketAddress remote, FailureCategory category) {
        emit(EventType.AUTHENTICATION, Operation.LOGIN, Result.FAILURE, null, UNKNOWN, null, category, remote);
    }

    public static void keyCreated(String identity, String key, SocketAddress remote) {
        emit(EventType.KEY, Operation.SET, Result.SUCCESS, identity, null, key, null, remote);
    }

    public static void keyAccessed(String identity, String key, SocketAddress remote) {
        emit(EventType.KEY, Operation.GET, Result.SUCCESS, identity, null, key, null, remote);
    }

    public static void keyAccessFailed(String identity, String key, SocketAddress remote) {
        emit(EventType.KEY, Operation.GET, Result.FAILURE, identity, null, key, FailureCategory.KEY_NOT_FOUND, remote);
    }

    public static void keyDeleted(String identity, String key, SocketAddress remote) {
        emit(EventType.KEY, Operation.DELETE, Result.SUCCESS, identity, null, key, null, remote);
    }

    public static void decryptSucceeded(String identity, String key, SocketAddress remote) {
        emit(EventType.DECRYPT, Operation.DECRYPT, Result.SUCCESS, identity, null, key, null, remote);
    }

    public static void decryptFailed(String identity, String key, SocketAddress remote, FailureCategory category) {
        emit(EventType.DECRYPT, Operation.DECRYPT, Result.FAILURE, identity, null, key, category, remote);
    }

    public static void commandRejected(
            String identity, Operation operation, String key, SocketAddress remote, FailureCategory category) {
        emit(EventType.COMMAND_REJECTED, operation, Result.REJECTED, identity, null, key, category, remote);
    }

    private static void emit(
            EventType type,
            Operation operation,
            Result result,
            String identity,
            String unverifiedIdentity,
            String key,
            FailureCategory category,
            SocketAddress remote) {
        AuditEvent event = new AuditEvent(
                SCHEMA_VERSION,
                Instant.now(),
                type,
                operation,
                result,
                safeIdentity(identity),
                unverifiedIdentity,
                key,
                category,
                null,
                remoteIp(remote));
        if (result == Result.SUCCESS) AUDIT.info(event.toJson());
        else AUDIT.warn(event.toJson());
    }

    private static String safeIdentity(String identity) {
        if (identity == null) return null;
        return isSafeIdentity(identity) ? identity : "redacted";
    }

    private static boolean isSafeIdentity(String identity) {
        if (identity.isEmpty() || identity.length() > 128) return false;
        for (int i = 0; i < identity.length(); i++) {
            if (Character.isISOControl(identity.charAt(i))) return false;
        }
        return true;
    }

    private static String remoteIp(SocketAddress remote) {
        if (remote instanceof InetSocketAddress inet && inet.getAddress() != null) {
            return inet.getAddress().getHostAddress();
        }
        return UNKNOWN;
    }

    public String toJson() {
        StringBuilder json = new StringBuilder(256);
        json.append("{\"schemaVersion\":").append(schemaVersion);
        append(json, "timestamp", timestamp.toString());
        append(json, "eventType", eventType.value);
        append(json, "operation", operation.value);
        append(json, "result", result.value);
        append(json, "authIdentity", authIdentity);
        append(json, "unverifiedIdentity", unverifiedIdentity);
        append(json, "keyName", keyName);
        append(json, "failureCategory", failureCategory == null ? null : failureCategory.value);
        append(json, "correlationId", correlationId);
        append(json, "remoteIp", remoteIp);
        return json.append('}').toString();
    }

    private static void append(StringBuilder json, String name, String value) {
        if (value == null) return;
        json.append(',').append('"').append(name).append("\":\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> json.append("\\\"");
                case '\\' -> json.append("\\\\");
                case '\b' -> json.append("\\b");
                case '\f' -> json.append("\\f");
                case '\n' -> json.append("\\n");
                case '\r' -> json.append("\\r");
                case '\t' -> json.append("\\t");
                default -> {
                    if (c < 0x20) json.append(String.format("\\u%04x", (int) c));
                    else json.append(c);
                }
            }
        }
        json.append('"');
    }
}
