package io.canis.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.canis.audit.AuditEvent.EventType;
import io.canis.audit.AuditEvent.FailureCategory;
import io.canis.audit.AuditEvent.Operation;
import io.canis.audit.AuditEvent.Result;
import java.net.InetSocketAddress;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class AuditEventTest {

    @Test
    void serializesStableFieldsAndEscapesIdentity() {
        AuditEvent event = new AuditEvent(
                1,
                Instant.parse("2026-12-05T12:00:00Z"),
                EventType.KEY,
                Operation.GET,
                Result.SUCCESS,
                "app\"\\name",
                null,
                "service-A",
                null,
                "123e4567-e89b-12d3-a456-426614174000",
                "127.0.0.1");

        assertEquals(
                "{\"schemaVersion\":1,\"timestamp\":\"2026-12-05T12:00:00Z\","
                        + "\"eventType\":\"key\",\"operation\":\"get\",\"result\":\"success\","
                        + "\"authIdentity\":\"app\\\"\\\\name\",\"keyName\":\"service-A\","
                        + "\"correlationId\":\"123e4567-e89b-12d3-a456-426614174000\","
                        + "\"remoteIp\":\"127.0.0.1\"}",
                event.toJson());
    }

    @Test
    void rejectsInvalidIdentityKeyAndFailureFields() {
        Instant now = Instant.parse("2026-12-05T12:00:00Z");
        assertThrows(
                IllegalArgumentException.class,
                () -> new AuditEvent(
                        1,
                        now,
                        EventType.AUTHENTICATION,
                        Operation.LOGIN,
                        Result.FAILURE,
                        "admin",
                        "unknown",
                        null,
                        FailureCategory.INVALID_CREDENTIALS,
                        null,
                        "127.0.0.1"));
        assertThrows(
                IllegalArgumentException.class,
                () -> new AuditEvent(
                        1,
                        now,
                        EventType.DECRYPT,
                        Operation.DECRYPT,
                        Result.FAILURE,
                        "admin",
                        null,
                        "key secret\nPAYLOAD",
                        FailureCategory.DECRYPTION_FAILED,
                        null,
                        "127.0.0.1"));
        assertThrows(
                IllegalArgumentException.class,
                () -> new AuditEvent(
                        1,
                        now,
                        EventType.KEY,
                        Operation.SET,
                        Result.SUCCESS,
                        "admin",
                        null,
                        "key",
                        FailureCategory.KEY_NOT_FOUND,
                        null,
                        "127.0.0.1"));
        assertThrows(
                IllegalArgumentException.class,
                () -> new AuditEvent(
                        1,
                        now,
                        EventType.AUTHENTICATION,
                        Operation.LOGIN,
                        Result.FAILURE,
                        null,
                        "claimed-user",
                        null,
                        FailureCategory.INVALID_CREDENTIALS,
                        null,
                        "127.0.0.1"));
    }

    @Test
    void emittedFailureUsesGenericIdentityAndFixedCategory() {
        Logger logger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            AuditEvent.authenticationFailed(
                    new InetSocketAddress("127.0.0.1", 3307), FailureCategory.INVALID_CREDENTIALS);
            AuditEvent.decryptFailed(
                    "service", "key", new InetSocketAddress("127.0.0.1", 3307), FailureCategory.DECRYPTION_FAILED);
            AuditEvent.authenticationSucceeded("SECRET_MARKER\nadmin", new InetSocketAddress("127.0.0.1", 3307));
            String login = appender.list.get(0).getFormattedMessage();
            String decrypt = appender.list.get(1).getFormattedMessage();
            String redacted = appender.list.get(2).getFormattedMessage();
            assertTrue(login.contains("\"unverifiedIdentity\":\"unknown\""));
            assertFalse(login.contains("\"authIdentity\""));
            assertTrue(login.contains("\"failureCategory\":\"invalid_credentials\""));
            assertTrue(decrypt.contains("\"keyName\":\"key\""));
            assertTrue(decrypt.contains("\"failureCategory\":\"decryption_failed\""));
            assertTrue(redacted.contains("\"authIdentity\":\"redacted\""));
            assertFalse(redacted.contains("SECRET_MARKER"));
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }
    }
}
