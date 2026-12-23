package io.canis.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.canis.audit.AuditEvent.FailureCategory;
import java.net.InetSocketAddress;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class AuditEventTest {

    @Test
    void logsFailureWithGenericIdentityAndFixedCategory() {
        ListAppender<ILoggingEvent> appender = captureAuditLogs();
        try {
            AuditEvent.authenticationFailed(
                    new InetSocketAddress("127.0.0.1", 3307), FailureCategory.INVALID_CREDENTIALS);

            String message = appender.list.get(0).getFormattedMessage();
            assertEquals(
                    "event=authentication op=login result=failure identity=unknown "
                            + "reason=invalid_credentials ip=127.0.0.1",
                    message);
        } finally {
            stopCapturing(appender);
        }
    }

    @Test
    void redactsUnsafeIdentityAndRejectsInvalidKey() {
        ListAppender<ILoggingEvent> appender = captureAuditLogs();
        try {
            AuditEvent.authenticationSucceeded("SECRET_MARKER\nadmin", new InetSocketAddress("127.0.0.1", 3307));

            String message = appender.list.get(0).getFormattedMessage();
            assertTrue(message.contains("identity=redacted"));
            assertFalse(message.contains("SECRET_MARKER"));
        } finally {
            stopCapturing(appender);
        }

        assertThrows(IllegalArgumentException.class, () -> AuditEvent.keyCreated("admin", "key secret\nPAYLOAD", null));
    }

    private static ListAppender<ILoggingEvent> captureAuditLogs() {
        Logger logger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        return appender;
    }

    private static void stopCapturing(ListAppender<ILoggingEvent> appender) {
        Logger logger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        logger.detachAppender(appender);
        appender.stop();
    }
}
