package io.canis.jpaw.client;

import static io.canis.jpaw.utils.EnvironmentLoader.loadEnvironment;

import io.canis.jpaw.pojo.Environment;
import io.canis.jpaw.utils.EnvelopeCryptographer;
import io.canis.jpaw.utils.Parser;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class JpawClient implements Jpaw, AutoCloseable {

    private static final String OK = "OK";
    private static final String KEY_NOT_FOUND = "ERROR: Key not found";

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
    public PublicKey get(String serviceName) throws IOException {
        String command = String.format("|get %s", ServiceNameValidator.requireValid(serviceName));
        String wireResponse = this.socketClient.sendCommand(command);
        if (wireResponse == null || !wireResponse.startsWith("|s>")) {
            throw new IOException("Malformed public key response from server.");
        }

        String response = Parser.parseString(wireResponse);
        if (KEY_NOT_FOUND.equals(response)) {
            return null;
        }
        if (response.startsWith("ERROR:")) {
            throw new IOException(response);
        }

        try {
            byte[] encodedKey = Base64.getDecoder().decode(response);
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encodedKey));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new IOException("Malformed public key response from server.", e);
        }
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
        PublicKey publicKey = get(key);
        if (publicKey == null) {
            throw new IOException(KEY_NOT_FOUND);
        }
        try {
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
