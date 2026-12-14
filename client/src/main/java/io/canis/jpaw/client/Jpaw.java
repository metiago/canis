package io.canis.jpaw.client;

import java.io.IOException;
import java.security.PublicKey;
import java.util.Optional;

/** The {@code Jpaw} interface provides health checks, key management by service name, and key recovery. */
public interface Jpaw {

    /**
     * Retrieves the health status of the server.
     *
     * @return a {@code String} representing the health status.
     * @throws IOException if an I/O error occurs while retrieving the health status.
     */
    String health() throws IOException;

    /**
     * Retrieves the CANISP protocol version supported by the connected server.
     *
     * @return the protocol version, for example {@code CANISP/1}.
     * @throws IOException if an I/O error occurs while retrieving the version.
     */
    String protocolVersion() throws IOException;

    /**
     * Sets a value associated with the specified key.
     *
     * @param key the key to associate with the value.
     * @return a {@code String} indicating the result of the operation.
     * @throws IOException if an I/O error occurs while setting the value.
     */
    String set(String key) throws IOException;

    /**
     * Retrieves the RSA public key registered under the exact service name.
     *
     * @param serviceName the registered service name
     * @return an {@link Optional} containing the public key, or {@link Optional#empty()} if no key exists for the
     *     service
     * @throws IOException if communication fails, the server reports an error, or the response is malformed
     * @throws IllegalArgumentException if the service name is invalid
     */
    Optional<PublicKey> get(String serviceName) throws IOException;

    /**
     * Decrypts encrypted data using the private key stored for the specified key. The private key remains on the
     * server.
     *
     * @param key the registered key whose private key should be used.
     * @param encryptedData encrypted bytes to decrypt.
     * @return decrypted bytes returned by the server.
     * @throws IOException if an I/O error occurs while decrypting the data.
     */
    byte[] decrypt(String key, byte[] encryptedData) throws IOException;

    /**
     * Deletes the value associated with the specified key.
     *
     * @param key the key to be deleted.
     * @return {@code true} if the key was successfully deleted, {@code false} otherwise.
     * @throws IOException if an I/O error occurs while deleting the key.
     */
    boolean delete(String key) throws IOException;
}
