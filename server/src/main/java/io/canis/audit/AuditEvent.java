package io.canis.audit;

import io.canis.protocol.ServiceNameValidator;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class AuditEvent {
    private static final Logger AUDIT = LoggerFactory.getLogger("io.canis.audit");
    private static final String UNKNOWN = "unknown";

    public enum Operation {
        LOGIN,
        SET,
        GET,
        DELETE,
        DECRYPT,
        VERSION,
        HEALTH,
        UNKNOWN
    }

    public enum FailureCategory {
        REQUEST_TOO_LARGE,
        MISSING_LOGIN,
        INVALID_LOGIN_FORMAT,
        INVALID_CREDENTIALS,
        UNKNOWN_COMMAND,
        INVALID_SERVICE_NAME,
        SERVICE_ALREADY_EXISTS,
        KEY_NOT_FOUND,
        INVALID_INPUT_FORMAT,
        DECRYPTION_FAILED,
        RATE_LIMIT_EXCEEDED,
        INTERNAL_ERROR,
        STORAGE_UNAVAILABLE,
        UNAUTHORIZED
    }

    private AuditEvent() {}

    public static void authenticationSucceeded(String identity, SocketAddress remote) {
        AUDIT.info(
                "event=authentication op=login result=success identity={} ip={}", safeId(identity), remoteIp(remote));
    }

    public static void authenticationFailed(SocketAddress remote, FailureCategory category) {
        AUDIT.warn(
                "event=authentication op=login result=failure identity={} reason={} ip={}",
                UNKNOWN,
                lower(category),
                remoteIp(remote));
    }

    public static void keyCreated(String identity, String key, SocketAddress remote) {
        AUDIT.info(
                "event=key op=set result=success identity={} key={} ip={}",
                safeId(identity),
                validKey(key),
                remoteIp(remote));
    }

    public static void keyAccessed(String identity, String key, SocketAddress remote) {
        AUDIT.info(
                "event=key op=get result=success identity={} key={} ip={}",
                safeId(identity),
                validKey(key),
                remoteIp(remote));
    }

    public static void keyAccessFailed(String identity, String key, SocketAddress remote) {
        AUDIT.warn(
                "event=key op=get result=failure identity={} key={} reason=key_not_found ip={}",
                safeId(identity),
                validKey(key),
                remoteIp(remote));
    }

    public static void keyDeleted(String identity, String key, SocketAddress remote) {
        AUDIT.info(
                "event=key op=del result=success identity={} key={} ip={}",
                safeId(identity),
                validKey(key),
                remoteIp(remote));
    }

    public static void decryptSucceeded(String identity, String key, SocketAddress remote) {
        AUDIT.info(
                "event=decrypt op=decrypt result=success identity={} key={} ip={}",
                safeId(identity),
                validKey(key),
                remoteIp(remote));
    }

    public static void decryptFailed(String identity, String key, SocketAddress remote, FailureCategory category) {
        AUDIT.warn(
                "event=decrypt op=decrypt result=failure identity={} key={} reason={} ip={}",
                safeId(identity),
                validKey(key),
                lower(category),
                remoteIp(remote));
    }

    public static void commandRejected(
            String identity, Operation op, String key, SocketAddress remote, FailureCategory category) {
        AUDIT.warn(
                "event=command_rejected op={} result=rejected identity={} key={} reason={} ip={}",
                lower(op),
                safeId(identity),
                validKey(key),
                lower(category),
                remoteIp(remote));
    }

    private static String safeId(String id) {
        if (id == null || id.isEmpty() || id.length() > 128 || id.chars().anyMatch(Character::isISOControl)) {
            return "redacted";
        }
        return id;
    }

    private static String validKey(String key) {
        if (key == null) return "none";
        if (!ServiceNameValidator.isValid(key)) {
            throw new IllegalArgumentException("Invalid key name");
        }
        return key;
    }

    private static String remoteIp(SocketAddress remote) {
        if (remote instanceof InetSocketAddress inet && inet.getAddress() != null) {
            String ip = inet.getAddress().getHostAddress();
            if (ip.length() <= 64 && ip.matches("[A-Za-z0-9:.%_-]+")) return ip;
        }
        return UNKNOWN;
    }

    private static String lower(Enum<?> value) {
        return value == null ? "none" : value.name().toLowerCase();
    }
}
