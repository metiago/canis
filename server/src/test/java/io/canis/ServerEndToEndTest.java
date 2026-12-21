package io.canis;

import static org.junit.jupiter.api.Assertions.*;

import io.canis.config.Environment;
import io.canis.crypto.Cryptographer;
import io.canis.jpaw.client.JpawClient;
import io.canis.jpaw.utils.EnvelopeCryptographer;
import io.canis.store.KeyValueStore;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ServerEndToEndTest {

    @TempDir
    Path tempDir;

    private TlsTestSupport tls;

    @Test
    void databaseLossStopsTlsServiceWithoutCreatingReplacement() throws Exception {
        tls = new TlsTestSupport(tempDir);
        Path database = tempDir.resolve("runtime-loss.db");
        Path secret = tempDir.resolve("runtime-loss.key");
        Server server = startServer(database, secret);
        try {
            int port = waitForPort(server);
            assertTrue(port > 0);
            Files.delete(database);
            assertThrows(Exception.class, () -> sendAuthenticatedCommand(port, "|health"));
            long deadline = System.currentTimeMillis() + 3000;
            while (server.getPort() != 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(0, server.getPort());
            assertFalse(Files.exists(database));
        } finally {
            server.stop();
        }
    }

    @Test
    void testAuthenticatedCommandFlowAndPersistenceAcrossRestart() throws Exception {
        tls = new TlsTestSupport(tempDir);
        Path databasePath = tempDir.resolve("db.dat");
        Path secretKeyPath = tempDir.resolve("secret.key");

        String expectedResponse;
        Server firstServer = startServer(databasePath, secretKeyPath);
        try {
            int port = waitForPort(firstServer);

            assertEquals("|s>CANISP/1", sendAuthenticatedCommand(port, "|version"));
            assertEquals("|s>ERROR: unauthorized", sendAuthenticatedCommand(port, "|set serviceA"));
            assertEquals("|s>OK", sendAuthenticatedCommand(port, "|set client"));
            var persistedStore = new KeyValueStore(databasePath.toString(), secretKeyPath.toString());
            expectedResponse = "|s>" + persistedStore.get("client").publicKey();
            assertEquals(expectedResponse, sendAuthenticatedCommand(port, "|get client"));
            assertEquals("|s>ERROR: Key not found", sendAuthenticatedCommand(port, "|get servicea"));

            // The next commands exercise parsing, not the five-requests-per-second limit.
            Thread.sleep(1100);

            assertEquals("Unknown command", sendAuthenticatedCommand(port, "|get-public serviceA"));
            assertEquals("Unknown command", sendAuthenticatedCommand(port, "|list"));
        } finally {
            firstServer.stop();
        }

        Server restartedServer = startServer(databasePath, secretKeyPath);
        try {
            int port = waitForPort(restartedServer);

            assertEquals(expectedResponse, sendAuthenticatedCommand(port, "|get client"));

            assertEquals("|s>OK", sendAuthenticatedCommand(port, "|del client"));
            assertEquals("|s>ERROR: Key not found", sendAuthenticatedCommand(port, "|get client"));
        } finally {
            restartedServer.stop();
        }
    }

    @Test
    void officialClientCompletesFileWorkflowAgainstTlsServer() throws Exception {
        tls = new TlsTestSupport(tempDir);
        Path databasePath = tempDir.resolve("file-flow-db.dat");
        Path secretKeyPath = tempDir.resolve("file-flow-secret.key");
        Server server = startServer(databasePath, secretKeyPath);
        try {
            int port = waitForPort(server);
            var clientEnvironment =
                    new io.canis.jpaw.pojo.Environment("localhost", port, "admin", "123", tls.clientTlsConfiguration());
            Path input = tempDir.resolve("input.txt");
            Path encrypted = tempDir.resolve("input.canis");
            Path decrypted = tempDir.resolve("output.txt");
            String original = "official client mTLS file workflow\n".repeat(50);
            Files.writeString(input, original, StandardCharsets.UTF_8);

            try (JpawClient client = new JpawClient(clientEnvironment)) {
                assertEquals("OK", client.set("client"));
                EnvelopeCryptographer.encryptFile(
                        input.toFile(), encrypted.toFile(), client.get("client").orElseThrow());
                EnvelopeCryptographer.decryptFile(
                        encrypted.toFile(),
                        decrypted.toFile(),
                        encryptedDataKey -> client.decrypt("client", encryptedDataKey));
            }

            assertEquals(original, Files.readString(decrypted, StandardCharsets.UTF_8));
        } finally {
            server.stop();
        }
    }

    @Test
    void rsaKeyDecryptsAfterRestartAndDeletionPersistsAcrossRestart() throws Exception {
        tls = new TlsTestSupport(tempDir);
        Path databasePath = tempDir.resolve("lifecycle-db.dat");
        Path secretKeyPath = tempDir.resolve("lifecycle-secret.key");
        Path input = tempDir.resolve("lifecycle-input.txt");
        Path encrypted = tempDir.resolve("lifecycle-input.canis");
        Path decrypted = tempDir.resolve("lifecycle-output.txt");
        Path afterDelete = tempDir.resolve("after-delete.txt");
        String original = "RSA lifecycle across CANIS restarts\n".repeat(20);
        Files.writeString(input, original, StandardCharsets.UTF_8);

        PublicKey originalPublicKey;
        Server firstServer = startServer(databasePath, secretKeyPath);
        try {
            var environment = new io.canis.jpaw.pojo.Environment(
                    "localhost", waitForPort(firstServer), "admin", "123", tls.clientTlsConfiguration());
            try (JpawClient client = new JpawClient(environment)) {
                assertEquals("OK", client.set("client"));
                originalPublicKey = client.get("client").orElseThrow();
                assertEquals("RSA", originalPublicKey.getAlgorithm());
                Cryptographer.encryptFile(input.toFile(), encrypted.toFile(), originalPublicKey);
            }
        } finally {
            firstServer.stop();
        }

        Thread.sleep(1100); // A restart keeps the process-wide rate-limit window.
        Server secondServer = startServer(databasePath, secretKeyPath);
        try {
            var environment = new io.canis.jpaw.pojo.Environment(
                    "localhost", waitForPort(secondServer), "admin", "123", tls.clientTlsConfiguration());
            try (JpawClient client = new JpawClient(environment)) {
                assertEquals(originalPublicKey, client.get("client").orElseThrow());
                EnvelopeCryptographer.decryptFile(
                        encrypted.toFile(),
                        decrypted.toFile(),
                        encryptedDataKey -> client.decrypt("client", encryptedDataKey));
                assertEquals(original, Files.readString(decrypted, StandardCharsets.UTF_8));
                assertTrue(client.delete("client"));
                assertThrows(
                        IOException.class,
                        () -> EnvelopeCryptographer.decryptFile(
                                encrypted.toFile(),
                                afterDelete.toFile(),
                                encryptedDataKey -> client.decrypt("client", encryptedDataKey)));
                assertFalse(Files.exists(afterDelete));
            }
        } finally {
            secondServer.stop();
        }

        Thread.sleep(1100);
        Server thirdServer = startServer(databasePath, secretKeyPath);
        try {
            var environment = new io.canis.jpaw.pojo.Environment(
                    "localhost", waitForPort(thirdServer), "admin", "123", tls.clientTlsConfiguration());
            try (JpawClient client = new JpawClient(environment)) {
                assertTrue(client.get("client").isEmpty());
                assertThrows(
                        IOException.class,
                        () -> EnvelopeCryptographer.decryptFile(
                                encrypted.toFile(),
                                afterDelete.toFile(),
                                encryptedDataKey -> client.decrypt("client", encryptedDataKey)));
                assertFalse(Files.exists(afterDelete));
            }
        } finally {
            thirdServer.stop();
        }
    }

    private Server startServer(Path databasePath, Path secretKeyPath) {
        if (java.nio.file.Files.notExists(secretKeyPath)) {
            try {
                MasterKeyTestSupport.provision(secretKeyPath);
            } catch (Exception e) {
                throw new IllegalStateException("Unable to provision test master key", e);
            }
        }
        if (Files.notExists(databasePath)) {
            KeyValueStore.initialize(databasePath.toString(), secretKeyPath.toString());
        }
        KeyValueStore store = new KeyValueStore(databasePath.toString(), secretKeyPath.toString());
        int maxConnections = 100;
        int acceptBacklog = 100;
        int queueTimeoutMs = 100;
        int socketTimeoutMs = 5_000;
        Environment base = tls.environment();
        Environment env = new Environment(
                base.password(),
                base.username(),
                base.port(),
                secretKeyPath,
                base.tls(),
                maxConnections,
                acceptBacklog,
                queueTimeoutMs,
                socketTimeoutMs);
        Server server = new Server(env, store);
        Thread serverThread = new Thread(server::start);
        serverThread.setDaemon(true);
        serverThread.start();
        return server;
    }

    private int waitForPort(Server server) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 3000;
        while (server.getPort() == 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
        return server.getPort();
    }

    private String sendAuthenticatedCommand(int port, String command) throws Exception {
        try (SSLSocket socket = tls.connect(port);
                PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                DataInputStream in = new DataInputStream(socket.getInputStream())) {

            out.println("|login admin:123");
            assertEquals("Authentication successful", readResponse(in));
            out.println(command);
            return readResponse(in);
        }
    }

    private String readResponse(DataInputStream in) throws IOException {
        int length = in.readInt();
        byte[] payload = new byte[length];
        in.readFully(payload);
        return new String(payload, StandardCharsets.UTF_8);
    }
}
