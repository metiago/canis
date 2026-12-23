package io.canis.handlers;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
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
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.LoggerFactory;

public class ClientHandlerTest {

    private static final AtomicInteger NEXT_CLIENT_IP = new AtomicInteger(1);

    @TempDir
    Path tempDir;

    @Test
    void testVersionCommandReturnsCanispVersion() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);

        Socket socket = mock(Socket.class);
        when(socket.getRemoteSocketAddress()).thenReturn(nextClientAddress());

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
        when(socket.getRemoteSocketAddress()).thenReturn(nextClientAddress());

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
        when(socket.getRemoteSocketAddress()).thenReturn(nextClientAddress());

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
                .anyMatch(event -> event.contains("event=decrypt")
                        && event.contains("result=success")
                        && event.contains("identity=serviceA")
                        && event.contains("key=serviceA")));
        assertFalse(auditAppender.list.stream()
                .map(ILoggingEvent::getFormattedMessage)
                .anyMatch(event -> event.contains(privateKey)));
        assertFalse(message.contains(privateKey));
        String publicKeyResponse = runCommand("|get serviceA", store);
        assertEquals("|s>" + store.get("serviceA").publicKey(), publicKeyResponse);
        assertFalse(publicKeyResponse.contains(privateKey));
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
                    .anyMatch(message ->
                            message.contains("event=key op=get result=success") && message.contains("key=serviceA")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void otherClientCannotMutateOrDecryptKey() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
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
                    .filter(message -> message.contains("event=command_rejected")
                            && message.contains("identity=app-b")
                            && message.contains("key=app-a")
                            && message.contains("reason=unauthorized"))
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
        String publicKey = Base64.getEncoder()
                .encodeToString(KeyPairGenerator.getInstance("RSA")
                        .generateKeyPair()
                        .getPublic()
                        .getEncoded());
        when(store.get("app-a")).thenReturn(null, new Entry("app-a", publicKey));
        when(store.create("app-a")).thenReturn(true);
        when(store.decrypt(org.mockito.ArgumentMatchers.eq("app-a"), org.mockito.ArgumentMatchers.any()))
                .thenReturn("plain".getBytes(StandardCharsets.UTF_8));

        assertEquals("|s>OK", runCommand("|set app-a", store, "app-a"));
        assertEquals("|s>" + publicKey, runCommand("|get app-a", store, "app-a"));
        assertEquals(
                "|s>" + Base64.getEncoder().encodeToString("plain".getBytes(StandardCharsets.UTF_8)),
                runCommand("|decrypt app-a YWJj", store, "app-a"));
        assertEquals("|s>OK", runCommand("|del app-a", store, "app-a"));
        verify(store).create("app-a");
        verify(store).decrypt(org.mockito.ArgumentMatchers.eq("app-a"), org.mockito.ArgumentMatchers.any());
        verify(store).delete("app-a");
    }

    static Stream<Entry> entriesWithoutPublicKey() {
        return Stream.of(null, new Entry("serviceA", null));
    }

    @ParameterizedTest(name = "stored entry: {0}")
    @MethodSource("entriesWithoutPublicKey")
    void testGetWithoutPublicKeyReturnsKeyNotFound(Entry stored) throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        when(store.get("serviceA")).thenReturn(stored);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);
        try {
            assertEquals(stringResponse(ProtocolError.KEY_NOT_FOUND), runCommand("|get serviceA", store));
            verify(store).get("serviceA");
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("event=key op=get result=failure")
                            && message.contains("key=serviceA")
                            && message.contains("reason=key_not_found")));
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
                    .anyMatch(message -> message.contains("event=command_rejected op=version")
                            && message.contains("reason=rate_limit_exceeded")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    @Test
    void testSetRejectsDuplicateAndPreservesExistingEntry() throws Exception {
        Entry existing = new Entry("serviceA", "original-public");
        KeyValueStore store = mock(KeyValueStore.class);
        when(store.get("serviceA")).thenReturn(existing);

        String message = runCommand("|set serviceA", store, "serviceA");

        assertEquals("|s>ERROR: Service already exists", message);
        verify(store).get("serviceA");
        verifyNoInteractionsAfterGet(store);
    }

    @Test
    void testDeleteReturnsOkAndRecordsAuditEvent() throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);
        Logger auditLogger = (Logger) LoggerFactory.getLogger("io.canis.audit");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLogger.addAppender(appender);

        try {
            assertEquals("|s>OK", runCommand("|del serviceA", store, "serviceA"));
            verify(store).delete("serviceA");
            assertTrue(appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message ->
                            message.contains("event=key op=del result=success") && message.contains("key=serviceA")));
        } finally {
            auditLogger.detachAppender(appender);
            appender.stop();
        }
    }

    private void verifyNoInteractionsAfterGet(KeyValueStore store) throws Exception {
        org.mockito.Mockito.verify(store, org.mockito.Mockito.never()).create(org.mockito.ArgumentMatchers.anyString());
    }

    static Stream<Arguments> commandsRejectedBeforeStoreAccess() {
        return Stream.of(
                Arguments.of("|list", "Unknown command"),
                Arguments.of("|get-public", "Unknown command"),
                Arguments.of("|get-public serviceA", "Unknown command"),
                Arguments.of("|getserviceA", "Unknown command"),
                Arguments.of("|set service A", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of("|get", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of("|get ", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of("|get service|A", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of("|get service:A", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of("|decrypt service|A YWJj", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of("|del service:A", stringResponse(ProtocolError.INVALID_SERVICE_NAME)),
                Arguments.of(
                        "|decrypt serviceA payload with spaces", stringResponse(ProtocolError.INVALID_INPUT_FORMAT)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("commandsRejectedBeforeStoreAccess")
    void invalidCommandsAreRejectedBeforeStoreAccess(String command, String expectedResponse) throws Exception {
        KeyValueStore store = mock(KeyValueStore.class);

        assertEquals(expectedResponse, runCommand(command, store));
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
            String response = runCommand("|decrypt serviceA YWJj", store, "serviceA");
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
                    .anyMatch(logMessage -> logMessage.contains("event=command_rejected op=set")
                            && logMessage.contains("reason=invalid_service_name")));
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
                    .anyMatch(message -> message.contains("reason=storage_unavailable")));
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

    // A unique address per request keeps these tests out of the process-wide rate-limit bucket
    // that the real-socket tests share on 127.0.0.1.
    private static InetSocketAddress nextClientAddress() {
        return new InetSocketAddress("127.0.1." + NEXT_CLIENT_IP.getAndIncrement(), 3307);
    }

    private static String stringResponse(ProtocolError error) {
        return "|s>" + error.wireMessage();
    }

    private String runCommand(String command, KeyValueStore store) throws Exception {
        return runCommand(command, store, "app-a");
    }

    private String runCommand(String command, KeyValueStore store, String identity) throws Exception {
        Socket socket = mock(Socket.class);
        when(socket.getRemoteSocketAddress()).thenReturn(nextClientAddress());

        ByteArrayOutputStream response = new ByteArrayOutputStream();
        ClientHandler handler = new ClientHandler(
                socket, new BufferedReader(new StringReader(command)), new DataOutputStream(response), store, identity);

        handler.run();

        return readResponse(response.toByteArray());
    }
}
