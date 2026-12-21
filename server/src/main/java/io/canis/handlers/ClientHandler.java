package io.canis.handlers;

import static io.canis.handlers.Command.CANISP_VERSION;
import static io.canis.handlers.Command.INVALID_COMMAND;
import static io.canis.handlers.Command.OK_COMMAND;
import static io.canis.protocol.ProtocolError.*;

import io.canis.audit.AuditEvent;
import io.canis.audit.AuditEvent.FailureCategory;
import io.canis.audit.AuditEvent.Operation;
import io.canis.net.BoundedLineReader;
import io.canis.net.BoundedLineReader.LineTooLongException;
import io.canis.net.RateLimiter;
import io.canis.protocol.ServiceNameValidator;
import io.canis.store.Entry;
import io.canis.store.KeyValueStore;
import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.NoSuchElementException;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class ClientHandler implements Runnable {

    private static final Logger logger = LoggerFactory.getLogger(ClientHandler.class);

    private final Socket socket;
    private final BufferedReader in;
    private final DataOutputStream out;
    private final KeyValueStore store;
    private final String serviceIdentity;

    public ClientHandler(
            Socket socket, BufferedReader in, DataOutputStream out, KeyValueStore store, String serviceIdentity) {
        this.socket = socket;
        this.in = in;
        this.out = out;
        this.store = store;
        this.serviceIdentity = Objects.requireNonNull(serviceIdentity, "serviceIdentity");
    }

    public void run() {

        try {
            String input;
            while ((input = readCommand()) != null) {
                try {
                    store.ensureHealthy();
                    executeCommand(input, out);
                } catch (RuntimeException e) {
                    Command command = Command.parse(input);
                    boolean storageFailure = e instanceof IllegalStateException;
                    logger.error(
                            "Client command failed: {}", storageFailure ? "storage_unavailable" : "internal_error");
                    AuditEvent.commandRejected(
                            serviceIdentity,
                            auditOperation(command),
                            null,
                            socket.getRemoteSocketAddress(),
                            storageFailure ? FailureCategory.STORAGE_UNAVAILABLE : FailureCategory.INTERNAL_ERROR);
                    sendResponse(out, SERVICE_UNAVAILABLE.wireMessage());
                    return;
                }
            }

        } catch (IOException | NoSuchAlgorithmException e) {
            logger.error("Client command processing failed");
        } finally {
            try {
                socket.close();
            } catch (IOException e) {
                logger.warn("Client socket close failed");
            }
        }
    }

    private String readCommand() throws IOException {
        try {
            return BoundedLineReader.readLine(in);
        } catch (LineTooLongException e) {
            logger.warn("Request exceeded maximum size for IP {}", this.socket.getRemoteSocketAddress());
            AuditEvent.commandRejected(
                    serviceIdentity,
                    Operation.UNKNOWN,
                    null,
                    this.socket.getRemoteSocketAddress(),
                    FailureCategory.REQUEST_TOO_LARGE);
            sendResponse(out, REQUEST_TOO_LARGE.wireMessage());
            return null;
        }
    }

    private void executeCommand(String input, DataOutputStream out) throws IOException, NoSuchAlgorithmException {

        var remoteAddress = this.socket.getRemoteSocketAddress();
        var clientIp = (remoteAddress instanceof InetSocketAddress inet)
                ? inet.getAddress().getHostAddress()
                : Objects.toString(remoteAddress, "unknown");
        var command = Command.parse(input);
        if (!(command instanceof Command.Health) && !RateLimiter.allowRequest(clientIp)) {
            AuditEvent.commandRejected(
                    serviceIdentity, auditOperation(command), null, remoteAddress, FailureCategory.RATE_LIMIT_EXCEEDED);
            sendResponse(out, RATE_LIMIT_EXCEEDED.wireMessage());
            return;
        }

        switch (command) {
            case Command.Version() -> getProtocolVersion(out, remoteAddress);
            case Command.Health() -> healthCheck(out, remoteAddress);
            case Command.Add(var serviceName) -> handleAdd(serviceName, out, remoteAddress);
            case Command.Get(var serviceName) -> handleGet(serviceName, out, remoteAddress);
            case Command.Decrypt(var payload) -> handleDecrypt(payload, out, remoteAddress);
            case Command.Delete(var serviceName) -> handleDelete(serviceName, out, remoteAddress);
            case Command.Unknown() -> invalidCommand(out, remoteAddress);
        }
    }

    private void getProtocolVersion(DataOutputStream out, SocketAddress remoteAddress) throws IOException {
        logger.info("Returning protocol version for IP {}", remoteAddress);
        sendResponse(out, CANISP_VERSION);
    }

    private void healthCheck(DataOutputStream out, SocketAddress remoteAddress) throws IOException {
        logger.info("Performing health check for IP {}", remoteAddress);
        sendResponse(out, OK_COMMAND);
    }

    private void invalidCommand(DataOutputStream out, SocketAddress remoteAddress) throws IOException {
        logger.warn("Invalid command received from IP {}", remoteAddress);
        AuditEvent.commandRejected(
                serviceIdentity, Operation.UNKNOWN, null, remoteAddress, FailureCategory.UNKNOWN_COMMAND);
        writeBytes(out, INVALID_COMMAND);
    }

    private void writeBytes(DataOutputStream out, String payload) throws IOException {
        var bytes = payload.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private void sendResponse(DataOutputStream out, String payload) throws IOException {
        writeBytes(out, "|s>" + payload);
    }

    private boolean rejectIfInvalidServiceName(String serviceName, Operation operation, DataOutputStream out)
            throws IOException {
        if (ServiceNameValidator.isValid(serviceName)) {
            return false;
        }

        SocketAddress remoteAddress = this.socket.getRemoteSocketAddress();
        logger.warn("Invalid service name received from IP {}", remoteAddress);
        AuditEvent.commandRejected(
                serviceIdentity, operation, null, remoteAddress, FailureCategory.INVALID_SERVICE_NAME);
        sendResponse(out, INVALID_SERVICE_NAME.wireMessage());
        return true;
    }

    private void handleAdd(String serviceName, DataOutputStream out, SocketAddress remoteAddress)
            throws IOException, NoSuchAlgorithmException {
        logger.info("Adding key for IP {}", remoteAddress);

        if (rejectIfInvalidServiceName(serviceName, Operation.SET, out)
                || rejectIfUnauthorized(serviceName, Operation.SET, out, remoteAddress)) {
            return;
        }

        if (!add(serviceName)) {
            AuditEvent.commandRejected(
                    serviceIdentity, Operation.SET, serviceName, remoteAddress, FailureCategory.SERVICE_ALREADY_EXISTS);
            sendResponse(out, SERVICE_ALREADY_EXISTS.wireMessage());
            return;
        }

        AuditEvent.keyCreated(serviceIdentity, serviceName, remoteAddress);
        sendResponse(out, OK_COMMAND);
    }

    private boolean add(String serviceName) throws NoSuchAlgorithmException {
        if (store.get(serviceName) != null) {
            return false;
        }
        return store.create(serviceName);
    }

    private void handleGet(String serviceName, DataOutputStream out, SocketAddress remoteAddress) throws IOException {
        logger.info("Getting public key for IP {}", remoteAddress);

        if (rejectIfInvalidServiceName(serviceName, Operation.GET, out)) {
            return;
        }

        Entry entry = store.get(serviceName);
        if (entry == null || entry.publicKey() == null) {
            AuditEvent.keyAccessFailed(serviceIdentity, serviceName, remoteAddress);
            sendResponse(out, KEY_NOT_FOUND.wireMessage());
            return;
        }

        AuditEvent.keyAccessed(serviceIdentity, serviceName, remoteAddress);
        sendResponse(out, entry.publicKey());
    }

    private void delete(String key) {
        store.delete(key);
    }

    private void handleDelete(String serviceName, DataOutputStream out, SocketAddress remoteAddress)
            throws IOException {
        logger.info("Deleting key for IP {}", remoteAddress);

        if (rejectIfInvalidServiceName(serviceName, Operation.DELETE, out)
                || rejectIfUnauthorized(serviceName, Operation.DELETE, out, remoteAddress)) {
            return;
        }

        delete(serviceName);
        AuditEvent.keyDeleted(serviceIdentity, serviceName, remoteAddress);
        sendResponse(out, OK_COMMAND);
    }

    private boolean rejectIfUnauthorized(
            String serviceName, Operation operation, DataOutputStream out, SocketAddress remoteAddress)
            throws IOException {
        if (!serviceName.equals(serviceIdentity)) {
            AuditEvent.commandRejected(
                    serviceIdentity, operation, serviceName, remoteAddress, FailureCategory.UNAUTHORIZED);
            sendResponse(out, UNAUTHORIZED.wireMessage());
            return true;
        }
        return false;
    }

    private void handleDecrypt(String args, DataOutputStream out, SocketAddress remoteAddress) throws IOException {
        logger.info("Decrypting payload for IP {}", remoteAddress);
        String[] parts = args.split("\\s+");
        if (parts.length != 2) {
            AuditEvent.decryptFailed(serviceIdentity, null, remoteAddress, FailureCategory.INVALID_INPUT_FORMAT);
            sendResponse(out, INVALID_INPUT_FORMAT.wireMessage());
            return;
        }

        String serviceName = parts[0];
        if (rejectIfInvalidServiceName(serviceName, Operation.DECRYPT, out)
                || rejectIfUnauthorized(serviceName, Operation.DECRYPT, out, remoteAddress)) {
            return;
        }

        try {
            byte[] encryptedData = Base64.getDecoder().decode(parts[1]);
            byte[] decryptedData = store.decrypt(serviceName, encryptedData);
            AuditEvent.decryptSucceeded(serviceIdentity, serviceName, remoteAddress);
            sendResponse(out, Base64.getEncoder().encodeToString(decryptedData));
        } catch (NoSuchElementException e) {
            AuditEvent.decryptFailed(serviceIdentity, serviceName, remoteAddress, FailureCategory.KEY_NOT_FOUND);
            sendResponse(out, KEY_NOT_FOUND.wireMessage());
        } catch (Exception e) {
            logger.error("Decrypt operation failed: decryption_failed");
            AuditEvent.decryptFailed(serviceIdentity, serviceName, remoteAddress, FailureCategory.DECRYPTION_FAILED);
            sendResponse(out, DECRYPTION_FAILED.wireMessage());
        }
    }

    private static Operation auditOperation(Command command) {
        return switch (command) {
            case Command.Add ignored -> Operation.SET;
            case Command.Get ignored -> Operation.GET;
            case Command.Delete ignored -> Operation.DELETE;
            case Command.Decrypt ignored -> Operation.DECRYPT;
            case Command.Version ignored -> Operation.VERSION;
            case Command.Health ignored -> Operation.HEALTH;
            case Command.Unknown ignored -> Operation.UNKNOWN;
        };
    }
}
