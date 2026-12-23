package io.canis.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.canis.MasterKeyTestSupport;
import io.canis.Server;
import io.canis.TlsTestSupport;
import io.canis.store.KeyValueStore;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class SocketTest {
    @TempDir
    static Path tempDir;

    private static TlsTestSupport tls;
    private static Server server;

    @BeforeAll
    static void serverStart() throws Exception {
        tls = new TlsTestSupport(tempDir);
        MasterKeyTestSupport.provision(tempDir.resolve("secret.key"));
        KeyValueStore.initialize(
                tempDir.resolve("db.dat").toString(),
                tempDir.resolve("secret.key").toString());
        server = new Server(
                tls.environment(),
                new KeyValueStore(
                        tempDir.resolve("db.dat").toString(),
                        tempDir.resolve("secret.key").toString()));
        Thread serverThread = new Thread(server::start);
        serverThread.setDaemon(true);
        serverThread.start();
        long deadline = System.currentTimeMillis() + 3000;
        while (server.getPort() == 0 && System.currentTimeMillis() < deadline) {
            TimeUnit.MILLISECONDS.sleep(10);
        }
    }

    @AfterAll
    static void serverStop() {
        server.stop();
    }

    @Test
    void testMalformedLoginError() throws Exception {
        var resp = sendCommand("|login");
        assertEquals("Invalid input format", resp);
    }

    @Test
    public void testMultipleThreadOK() throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(3);
        try {
            List<Callable<String>> requests = Collections.nCopies(3, () -> sendAuthenticatedCommand("|health"));
            for (Future<String> response : executor.invokeAll(requests)) {
                assertEquals("|s>OK", response.get());
            }
        } finally {
            executor.shutdownNow();
        }

        assertEquals("|s>OK", sendAuthenticatedCommand("|set client"));
        String resp = sendAuthenticatedCommand("|get client");
        assertTrue(resp.matches("\\|s>[A-Za-z0-9+/]+={0,2}"));
    }

    String sendCommand(String command) throws Exception {

        try (Socket socket = tls.connect(server.getPort());
                PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                InputStream inputStream = socket.getInputStream();
                DataInputStream dataInputStream = new DataInputStream(inputStream)) {

            out.println(command);

            return readResponse(dataInputStream);
        }
    }

    String sendAuthenticatedCommand(String command) throws Exception {

        try (Socket socket = tls.connect(server.getPort());
                PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                InputStream inputStream = socket.getInputStream();
                DataInputStream dataInputStream = new DataInputStream(inputStream)) {

            out.println(String.format("|login %s:%s", username(), password()));
            assertEquals("Authentication successful", readResponse(dataInputStream));

            out.println(command);

            return readResponse(dataInputStream);
        }
    }

    String readResponse(DataInputStream dataInputStream) throws IOException {
        int length = dataInputStream.readInt();
        byte[] bytes = new byte[length];
        dataInputStream.readFully(bytes);

        return new String(bytes, StandardCharsets.UTF_8);
    }

    String username() {
        return "admin";
    }

    String password() {
        return "123";
    }
}
