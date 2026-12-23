package io.canis;

import static io.canis.config.EnvironmentLoader.loadEnvironment;

import io.canis.auth.LoginAuthenticator;
import io.canis.config.Environment;
import io.canis.config.TlsCipherPolicy;
import io.canis.config.TlsContextFactory;
import io.canis.handlers.ClientHandler;
import io.canis.net.ConnectionLimiter;
import io.canis.store.KeyValueStore;
import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class Server {

    private static final Logger logger = LoggerFactory.getLogger(Server.class);
    private static final int SHUTDOWN_TIMEOUT_SECONDS = 5;

    private final ExecutorService executorService;

    private final int port;
    private final LoginAuthenticator loginAuthenticator;
    private final KeyValueStore store;
    private final Path secretKeyPath;
    private final SSLContext tlsContext;
    private volatile boolean running;
    private volatile ServerSocket serverSocket;

    private final ConnectionLimiter connectionLimiter;
    private final int acceptBacklog;
    private final int socketTimeoutMs;

    public Server() {
        this(loadEnvironment(), Path.of("db.dat"));
    }

    Server(Environment env, Path databasePath) {
        this(env, new KeyValueStore(databasePath.toString(), env.secretKeyPath().toString()));
    }

    public Server(Environment env, KeyValueStore store) {
        if (env == null || store == null) {
            throw new IllegalStateException("CANIS server configuration incomplete");
        }
        store.verifyConfiguration(env.secretKeyPath());
        this.secretKeyPath = env.secretKeyPath();
        this.port = env.port();
        this.loginAuthenticator = new LoginAuthenticator(env.username(), env.password());
        this.store = store;
        this.tlsContext = TlsContextFactory.create(env.tls());
        this.executorService = Executors.newVirtualThreadPerTaskExecutor();

        this.acceptBacklog = env.acceptBacklog();
        this.socketTimeoutMs = env.socketTimeoutMs();
        this.connectionLimiter = new ConnectionLimiter(env.maxConnections(), env.queueTimeoutMs());
    }

    public void start() {

        try {
            store.verifyConfiguration(secretKeyPath);
            store.ensureHealthy();
        } catch (RuntimeException e) {
            shutdownExecutor();
            store.close();
            throw e;
        }

        running = true;

        try (var boundServerSocket =
                (SSLServerSocket) tlsContext.getServerSocketFactory().createServerSocket()) {

            TlsCipherPolicy.configure(boundServerSocket);
            boundServerSocket.setNeedClientAuth(true);
            boundServerSocket.bind(new InetSocketAddress(this.port), this.acceptBacklog);
            this.serverSocket = boundServerSocket;

            logger.info("TLS server is listening on port {}", boundServerSocket.getLocalPort());

            while (running) {
                try {
                    SSLSocket socket = (SSLSocket) boundServerSocket.accept();
                    Optional<ConnectionLimiter.Permit> permit = connectionLimiter.tryAcquire();
                    if (permit.isEmpty()) {
                        closeQuietly(socket);
                        continue;
                    }
                    try {
                        executorService.submit(() -> handleConnection(socket, permit.get()));
                    } catch (RejectedExecutionException e) {
                        permit.get().close();
                        closeQuietly(socket);
                    }
                } catch (SocketException e) {
                    if (running) {
                        logger.error("TLS server accept failed");
                        throw new IllegalStateException("TLS server accept failed");
                    }
                    break;
                }
            }

        } catch (TlsCipherPolicy.NoApprovedCipherSuiteException e) {
            logger.error("TLS server configuration rejected: no approved TLS 1.3 cipher suite is enabled");
            throw e;
        } catch (IOException e) {
            if (running) {
                logger.error("TLS server failed to bind or accept connections");
                throw new IllegalStateException("TLS server failed to start");
            }
        } finally {
            running = false;
            serverSocket = null;
            shutdownExecutor();
            store.close();
        }
    }

    public void stop() {
        running = false;
        ServerSocket currentServerSocket = serverSocket;
        if (currentServerSocket != null) {
            try {
                currentServerSocket.close();
            } catch (IOException e) {
                logger.warn("TLS server socket close failed");
            }
        }
    }

    public int getPort() {
        ServerSocket currentServerSocket = serverSocket;
        if (currentServerSocket == null) {
            return port;
        }
        return currentServerSocket.getLocalPort();
    }

    private void handleConnection(SSLSocket socket, ConnectionLimiter.Permit permit) {
        try (permit) {
            store.ensureHealthy();
            socket.setSoTimeout(this.socketTimeoutMs);
            TlsCipherPolicy.configure(socket);
            socket.setNeedClientAuth(true);
            socket.startHandshake();
            BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());

            Optional<String> serviceIdentity = loginAuthenticator.authenticate(socket, in, out);
            if (serviceIdentity.isPresent()) {
                new ClientHandler(socket, in, out, store, serviceIdentity.get()).run();
            } else {
                socket.close();
            }
        } catch (SSLException e) {
            logger.warn("TLS handshake or connection failed for {}", socket.getRemoteSocketAddress());
            closeQuietly(socket);
        } catch (IOException e) {
            logger.warn("Client connection failed for {}", socket.getRemoteSocketAddress());
            closeQuietly(socket);
        } catch (TlsCipherPolicy.NoApprovedCipherSuiteException e) {
            logger.warn("TLS connection rejected: no approved TLS 1.3 cipher suite is enabled");
            closeQuietly(socket);
        } catch (IllegalStateException e) {
            logger.error("CANIS database unavailable; stopping TLS listener");
            closeQuietly(socket);
            stop();
        } catch (RuntimeException e) {
            logger.error("Client connection failed: internal_error");
            closeQuietly(socket);
        } finally {
            if (!store.isHealthy()) {
                stop();
            }
        }
    }

    private void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException e) {
            logger.warn("Client socket close failed");
        }
    }

    private void shutdownExecutor() {
        executorService.shutdown();
        try {
            if (!executorService.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                executorService.shutdownNow();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            executorService.shutdownNow();
        }
    }

    public static void main(String[] args) {
        if (args.length == 1 && "--init-db".equals(args[0])) {
            Environment env = loadEnvironment();
            KeyValueStore.initialize("db.dat", env.secretKeyPath().toString());
            return;
        }
        if (args.length != 0) {
            throw new IllegalArgumentException("Usage: Server [--init-db]");
        }
        Server server = new Server();
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop, "canis-shutdown"));
        server.start();
    }
}
