package io.canis.handlers;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.canis.MasterKeyTestSupport;
import io.canis.crypto.Cryptographer;
import io.canis.crypto.SymmetricGenerator;
import io.canis.net.BoundedLineReader;
import io.canis.protocol.ProtocolError;
import io.canis.store.Entry;
import io.canis.store.KeyValueStore;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.StringReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

public class ClientHandlerTest {

    private static final AtomicInteger NEXT_CLIENT_IP = new AtomicInteger(1);

    @TempDir
    Path tempDir;

    @Test
    void testVersionCommandReturnsCanispVersion() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);

        Socket socket = mock(Socket.class);
        when(socket.getRemoteSocketAddress()).thenReturn(new InetSocketAddress("127.0.0.1", 3307));

        ByteArrayOutputStream response = new ByteArrayOutputStream();
        ClientHandler handler = new ClientHandler(
                socket,
                new BufferedReader(new StringReader("|version")),
                new DataOutputStream(response),
                store,
                "test-service");

        handler.run();

        assertEquals("|s>CANISP/1", readResponse(response.toByteArray()));
    }

    @Test
    void testOversizedCommandIsRejected() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);

        Socket socket = mock(Socket.class);
        when(socket.getRemoteSocketAddress()).thenReturn(new InetSocketAddress("127.0.0.1", 3307));

        String oversizedCommand = "x".repeat(BoundedLineReader.MAX_LINE_CHARS + 1);
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        ClientHandler handler = new ClientHandler(
                socket,
                new BufferedReader(new StringReader(oversizedCommand)),
                new DataOutputStream(response),
                store,
                "test-service");

        handler.run();

        assertEquals(stringResponse(ProtocolError.REQUEST_TOO_LARGE), readResponse(response.toByteArray()));
    }

    @Test
    void testDecryptCommandUsesStoredPrivateKey() throws Exception {
        MasterKeyTestSupport.provision(tempDir.resolve("secret.key"));
        KeyValueStore.initialize(
                tempDir.resolve("db.dat").toString(),
                tempDir.resolve("secret.key").toString());
        KeyValueStore store = new KeyValueStore(
                tempDir.resolve("db.dat").toString(),
                tempDir.resolve("secret.key").toString());
        store.create("serviceA");
        String privateKey = storedPrivateKey(tempDir.resolve("db.dat"), tempDir.resolve("secret.key"));
        byte[] publicKeyBytes = Base64.getDecoder().decode(store.get("serviceA").publicKey());
        var publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(publicKeyBytes));

        byte[] plaintext = "file-key".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = Cryptographer.encrypt(plaintext, publicKey);

        Socket socket = mock(Socket.class);
        when(socket.getRemoteSocketAddress()).thenReturn(new InetSocketAddress("127.0.0.1", 3307));

        String command = "|decrypt serviceA " + Base64.getEncoder().encodeToString(encrypted);
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> auditAppender = new ListAppender<>();
        auditAppender.start();
        auditLogger.addAppender(auditAppender);
        ClientHandler handler = new ClientHandler(
                socket,
                new BufferedReader(new StringReader(command)),
                new DataOutputStream(response),
                store,
                "serviceA");

        try {
            handler.run();
        } finally {
            auditLogger.detachAppender(auditAppender);
            auditAppender.stop();
        }

        String message = readResponse(response.toByteArray());
        String decryptedBase64 = message.replace("|s>", "");

        assertArrayEquals(plaintext, Base64.getDecoder().decode(decryptedBase64));
        assertTrue(auditAppender.list.stream()
                .map(ILoggingEvent::getFormattedMessage)
                .anyMatch(event -> event.contains("\"eventType\":\"decrypt\"")
                        && event.contains("\"result\":\"success\"")
                        && event.contains("\"authIdentity\":\"serviceB\"")
                        && event.contains("\"keyName\":\"serviceA\"")));
        assertFalse(auditAppender.list.stream()
                .map(ILoggingEvent::getFormattedMessage)
                .anyMatch(event -> event.contains(privateKey)));
        assertFalse(message.contains(privateKey));
        String publicKeyResponse = runCommand("|get serviceA", store);
        assertEquals("|s>" + store.get("serviceA").publicKey(), publicKeyResponse);
        assertFalse(publicKeyResponse.contains(privateKey));
    }

    @ParameterizedTest
    @ValueSource(strings = {"|list", "|get-public", "|get-public serviceA", "|getserviceA"})
    void unsupportedCommandsDoNotLookUpKeys(String command) throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        assertEquals("Unknown command", runCommand(command, store));
        verify(store).ensureHealthy();
        verifyNoMoreInteractions(store);
    }

    @Test
    void testGetReturnsOnlyPublicKeyAndAuditsAccess() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        String publicKey = Base64.getEncoder()
                .encodeToString(KeyPairGenerator.getInstance("RSA")
                        .generateKeyPair()
                        .getPublic()
                        .getEncoded());
        when(store.get("serviceA")).thenReturn(new Entry("serviceA", publicKey));
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);
        try {
            assertEquals("|s>" + publicKey, runCommand("|get serviceA", store));
            verify(store).get("serviceA");
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("\"operation\":\"get\"")
                            && message.contains("\"result\":\"success\"")
                            && message.contains("\"keyName\":\"serviceA\"")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void otherClientCanGetPublicKeyButCannotMutateOrDecryptIt() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        String publicKey = Base64.getEncoder().encodeToString(KeyPairGenerator.getInstance("RSA")
                .generateKeyPair().getPublic().getEncoded());
        when(store.get("app-a")).thenReturn(new Entry("app-a", publicKey));

        assertEquals("|s>" + publicKey, runCommand("|get app-a", store, "app-b"));
        verify(store).get("app-a");

        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);
        try {
            for (String command : new String[] {"|set app-a", "|decrypt app-a YWJj", "|del app-a"}) {
                assertEquals(stringResponse(ProtocolError.UNAUTHORIZED), runCommand(command, store, "app-b"));
            }
            long rejected = appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .filter(message -> message.contains("\"eventType\":\"command_rejected\"")
                            && message.contains("\"authIdentity\":\"app-b\"")
                            && message.contains("\"keyName\":\"app-a\"")
                            && message.contains("\"failureCategory\":\"unauthorized\""))
                    .count();
            assertEquals(3, rejected);
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
        verify(store, never()).create("app-a");
        verify(store, never()).decrypt(org.mockito.ArgumentMatchers.eq("app-a"), org.mockito.ArgumentMatchers.any());
        verify(store, never()).delete("app-a");
    }

    @Test
    void ownerCanSetGetDecryptAndDeleteOwnKey() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        String publicKey = Base64.getEncoder().encodeToString(KeyPairGenerator.getInstance("RSA")
                .generateKeyPair().getPublic().getEncoded());
        when(store.get("app-a")).thenReturn(null, new Entry("app-a", publicKey));
        when(store.create("app-a")).thenReturn(true);
        when(store.decrypt(org.mockito.ArgumentMatchers.eq("app-a"), org.mockito.ArgumentMatchers.any()))
                .thenReturn("plain".getBytes(StandardCharsets.UTF_8));

        assertEquals("|s>OK", runCommand("|set app-a", store, "app-a"));
        assertEquals("|s>" + publicKey, runCommand("|get app-a", store, "app-a"));
        assertEquals("|s>" + Base64.getEncoder().encodeToString("plain".getBytes(StandardCharsets.UTF_8)),
                runCommand("|decrypt app-a YWJj", store, "app-a"));
        assertEquals("|s>OK", runCommand("|del app-a", store, "app-a"));
        verify(store).create("app-a");
        verify(store).decrypt(org.mockito.ArgumentMatchers.eq("app-a"), org.mockito.ArgumentMatchers.any());
        verify(store).delete("app-a");
    }

    @Test
    void testGetMissingKeyReturnsKeyNotFound() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);
        try {
            assertEquals(stringResponse(ProtocolError.KEY_NOT_FOUND), runCommand("|get missing", store));
            verify(store).get("missing");
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("\"operation\":\"get\"")
                            && message.contains("\"keyName\":\"missing\"")
                            && message.contains("\"failureCategory\":\"key_not_found\"")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void rateLimitedCommandRecordsItsOperationWithoutInput() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);
        try {
            for (int i = 0; i < 6; i++) {
                Socket socket = mock(Socket.class);
                when(socket.getRemoteSocketAddress()).thenReturn(new InetSocketAddress("127.0.2.1", 3307));
                ByteArrayOutputStream response = new ByteArrayOutputStream();
                new ClientHandler(
                                socket,
                                new BufferedReader(new StringReader("|version")),
                                new DataOutputStream(response),
                                store,
                                "test-service")
                        .run();
                if (i == 5) {
                    assertEquals(
                            stringResponse(ProtocolError.RATE_LIMIT_EXCEEDED), readResponse(response.toByteArray()));
                }
            }
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("\"operation\":\"version\"")
                            && message.contains("\"failureCategory\":\"rate_limit_exceeded\"")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void testGetEntryWithoutPublicKeyReturnsKeyNotFound() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        when(store.get("serviceA")).thenReturn(new Entry("serviceA", null));

        assertEquals(stringResponse(ProtocolError.KEY_NOT_FOUND), runCommand("|get serviceA", store));
    }

    @Test
    void testSetRejectsDuplicateAndPreservesExistingEntry() throws Exception {
        Entry existing = new Entry("serviceA", "original-public");
        KeyValueStore store = mock(KeyValueStore.class);
        when(store.get("serviceA")).thenReturn(existing);

        String message = runCommand("|set serviceA", store);

        assertEquals("|s>ERROR: Service already exists", message);
        verify(store).get("serviceA");
        verifyNoInteractionsAfterGet(store);
    }

    @Test
    void testSetCreatesEntryWhenServiceDoesNotExist() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        when(store.create("serviceA")).thenReturn(true);

        String message = runCommand("|set serviceA", store);

        assertEquals("|s>OK", message);
        verify(store).create("serviceA");
    }

    @Test
    void testDeleteReturnsOkAndRecordsAuditEvent() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);

        try {
            assertEquals("|s>OK", runCommand("|del serviceA", store));
            verify(store).delete("serviceA");
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("\"operation\":\"del\"")
                            && message.contains("\"result\":\"success\"")
                            && message.contains("\"keyName\":\"serviceA\"")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    private void verifyNoInteractionsAfterGet(KeyValueStore store) throws Exception {
        org.mockito.Mockito.verify(store, org.mockito.Mockito.never()).create(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void testInvalidServiceNamesAreRejectedBeforeStoreAccess() throws Exception {
        String[] invalidServiceNameCommands = {
            "|set service A",
            "|get",
            "|get ",
            "|get service|A",
            "|get service:A",
            "|decrypt service|A YWJj",
            "|del service:A"
        };

        for (String command : invalidServiceNameCommands) {
            KeyValueStore store = mock(KeyValueStore.class);

            String message = runCommand(command, store);

            assertEquals(stringResponse(ProtocolError.INVALID_SERVICE_NAME), message);
            verify(store).ensureHealthy();
            verifyNoMoreInteractions(store);
        }
    }

    @Test
    void testMalformedDecryptCommandIsRejectedBeforeStoreAccess() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);

        String message = runCommand("|decrypt serviceA payload with spaces", store);

        assertEquals(stringResponse(ProtocolError.INVALID_INPUT_FORMAT), message);
        verify(store).ensureHealthy();
        verifyNoMoreInteractions(store);
    }

    @Test
    void testDecryptFailureDoesNotExposePrivateKeyInResponseOrLogs() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        String encodedPrivateKey = Base64.getEncoder()
                .encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        KeyValueStore store = mock(KeyValueStore.class);
        when(store.decrypt(org.mockito.ArgumentMatchers.eq("serviceA"), org.mockito.ArgumentMatchers.any(byte[].class)))
                .thenThrow(new GeneralSecurityException(encodedPrivateKey));

        Logger handlerLogger = (Logger) LoggerFactory.getLogger(ClientHandler.class);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> handlerAppender = new ListAppender<>();
        ListAppender<ILoggingEvent> auditAppender = new ListAppender<>();
        handlerAppender.start();
        auditAppender.start();
        handlerLogger.addAppender(handlerAppender);
        auditLogger.addAppender(auditAppender);
        try {
            String response = runCommand("|decrypt serviceA YWJj", store);
            assertEquals(stringResponse(ProtocolError.DECRYPTION_FAILED), response);
            assertFalse(response.contains(encodedPrivateKey));
            assertTrue(handlerAppender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("Decrypt operation failed: decryption_failed")));
            assertFalse(handlerAppender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains(encodedPrivateKey)));
            assertFalse(auditAppender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains(encodedPrivateKey)));
            assertTrue(handlerAppender.list.stream().allMatch(event -> event.getThrowableProxy() == null));
        } finally {
            handlerLogger.detachAppender(handlerAppender);
            auditLogger.detachAppender(auditAppender);
            handlerAppender.stop();
            auditAppender.stop();
        }
    }

    @Test
    void testInvalidServiceNameAuditLogDoesNotIncludeRawPayload() throws Exception {
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);

        try {
            KeyValueStore store = mock(KeyValueStore.class);

            String message = runCommand("|set service|A", store);

            assertEquals(stringResponse(ProtocolError.INVALID_SERVICE_NAME), message);
            verify(store).ensureHealthy();
            verifyNoMoreInteractions(store);
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(logMessage -> logMessage.contains("\"eventType\":\"command_rejected\"")
                            && logMessage.contains("\"operation\":\"set\"")
                            && logMessage.contains("\"failureCategory\":\"invalid_service_name\"")));
            assertFalse(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(logMessage -> logMessage.contains("|set service|A") || logMessage.contains("service|A")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void storageFailureReturnsFixedResponseAndLogsOnlyCategory() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        doThrow(new IllegalStateException("secret-marker /private/path"))
                .when(store)
                .ensureHealthy();
        Logger handlerLogger = (Logger) LoggerFactory.getLogger(ClientHandler.class);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> handlerAppender = new ListAppender<>();
        ListAppender<ILoggingEvent> auditAppender = new ListAppender<>();
        handlerAppender.start();
        auditAppender.start();
        handlerLogger.addAppender(handlerAppender);
        auditLogger.addAppender(auditAppender);
        try {
            String response = runCommand("|get serviceA", store);
            assertEquals(stringResponse(ProtocolError.SERVICE_UNAVAILABLE), response);
            assertFalse(response.contains("secret-marker"));
            assertTrue(auditAppender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("\"failureCategory\":\"storage_unavailable\"")));
            assertTrue(handlerAppender.list.stream().allMatch(event -> event.getThrowableProxy() == null));
            assertTrue(java.util.stream.Stream.concat(
                            handlerAppender.list.stream().map(ILoggingEvent::getFormattedMessage),
                            auditAppender.list.stream().map(ILoggingEvent::getFormattedMessage))
                    .noneMatch(message -> message.contains("secret-marker") || message.contains("/private/path")));
        } finally {
            handlerLogger.detachAppender(handlerAppender);
            auditLogger.detachAppender(auditAppender);
            handlerAppender.stop();
            auditAppender.stop();
        }
    }

    private String readResponse(byte[] bytes) throws Exception {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes))) {
            int length = in.readInt();
            byte[] payload = new byte[length];
            in.readFully(payload);
            return new String(payload, StandardCharsets.UTF_8);
        }
    }

    private String storedPrivateKey(Path database, Path secret) throws Exception {
        byte[] serialized = new SymmetricGenerator(secret.toString()).decrypt(Files.readAllBytes(database));
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(serialized))) {
            in.skipNBytes("CANISDB1".length());
            assertEquals(1, in.readInt());
            readStoredString(in);
            readStoredString(in);
            readStoredString(in);
            return readStoredString(in);
        }
    }

    private String readStoredString(DataInputStream in) throws Exception {
        int length = in.readInt();
        return new String(in.readNBytes(length), StandardCharsets.UTF_8);
    }

    private String stringResponse(ProtocolError error) {
        return "|s>" + error.wireMessage();
    }

    private String runCommand(String command, KeyValueStore store) throws Exception {
        return runCommand(command, store, "app-a");
    }

    private String runCommand(String command, KeyValueStore store, String identity) throws Exception {
        Socket socket = mock(Socket.class);
        when(socket.getRemoteSocketAddress())
                .thenReturn(new InetSocketAddress("127.0.1." + NEXT_CLIENT_IP.getAndIncrement(), 3307));

        ByteArrayOutputStream response = new ByteArrayOutputStream();
        ClientHandler handler = new ClientHandler(
                socket,
                new BufferedReader(new StringReader(command)),
                new DataOutputStream(response),
                store,
                identity);

        handler.run();

        return readResponse(response.toByteArray());
    }
}
