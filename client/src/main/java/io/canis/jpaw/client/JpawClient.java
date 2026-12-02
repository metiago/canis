package io.canis.jpaw.client;

import static io.canis.jpaw.utils.EnvironmentLoader.loadEnvironment;

import io.canis.jpaw.pojo.Environment;
import io.canis.jpaw.utils.EnvelopeCryptographer;
import io.canis.jpaw.utils.Parser;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Map;

public class JpawClient implements Jpaw, AutoCloseable {

    private static final String OK = "OK";

    private final SocketClient socketClient;

    public JpawClient() throws IOException {
        this(loadEnvironment());
    }

    /** Creates a client with explicit externally loaded connection and TLS configuration. */
    public JpawClient(Environment env) throws IOException {
        this.socketClient = new SocketClient(env.host(), env.port(), env.username(), env.password(), env.tls());
    }

    JpawClient(SocketClient socketClient) {
        this.socketClient = socketClient;
    }

    @Override
    public String health() throws IOException {
        String command = "|health";
        return requireOk(this.socketClient.sendCommand(command));
    }

    @Override
    public String protocolVersion() throws IOException {
        String command = "|version";
        return Parser.parseString(this.socketClient.sendCommand(command));
    }

    @Override
    public String set(String key) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        String command = String.format("|set %s", serviceName);
        return requireOk(this.socketClient.sendCommand(command));
    }

    @Override
    public Map<String, Object> get(String key) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        String command = String.format("|get %s", serviceName);
        var socketResp = this.socketClient.sendCommand(command);
        String response = Parser.parseString(socketResp);
        if ("ERROR: Key not found".equals(response)) {
            return null;
        }
        if (response.startsWith("ERROR:")) {
            throw new IOException(response);
        }
        return Parser.parseMap(socketResp);
    }

    @Override
    public String getPublicKey(String key) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        String command = String.format("|get-public %s", serviceName);
        String response = Parser.parseString(this.socketClient.sendCommand(command));

        if (response.startsWith("ERROR:")) {
            throw new IOException(response);
        }

        return response;
    }

    @Override
    public byte[] decrypt(String key, byte[] encryptedData) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        String encryptedBase64 = Base64.getEncoder().encodeToString(encryptedData);
        String command = String.format("|decrypt %s %s", serviceName, encryptedBase64);
        String response = Parser.parseString(this.socketClient.sendCommand(command));

        if (response.startsWith("ERROR:")) {
            throw new IOException(response);
        }

        return Base64.getDecoder().decode(response);
    }

    @Override
    public void encryptFile(String key, File inputFile, File outputFile) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        try {
            PublicKey publicKey = EnvelopeCryptographer.publicKeyFromString(getPublicKey(serviceName));
            EnvelopeCryptographer.encryptFile(inputFile, outputFile, publicKey);
        } catch (GeneralSecurityException e) {
            throw new IOException("Failed to encrypt file.", e);
        }
    }

    @Override
    public void decryptFile(String key, File inputFile, File outputFile) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        try {
            EnvelopeCryptographer.decryptFile(
                    inputFile, outputFile, encryptedDataKey -> decrypt(serviceName, encryptedDataKey));
        } catch (GeneralSecurityException e) {
            throw new IOException("Failed to decrypt file.", e);
        }
    }

    @Override
    public boolean delete(String key) throws IOException {
        String serviceName = ServiceNameValidator.requireValid(key);
        String command = String.format("|del %s", serviceName);
        requireOk(this.socketClient.sendCommand(command));
        return true;
    }

    @Override
    public void close() throws IOException {
        this.socketClient.close();
    }

    private String requireOk(String response) throws IOException {
        String parsed = Parser.parseString(response);
        if (parsed.startsWith("ERROR:")) {
            throw new IOException(parsed);
        }
        if (!OK.equals(parsed)) {
            throw new IOException("Unexpected server response: " + parsed);
        }
        return parsed;
    }
}
