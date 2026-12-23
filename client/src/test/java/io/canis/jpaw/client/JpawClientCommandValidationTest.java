package io.canis.jpaw.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.EOFException;
import java.io.IOException;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.Base64;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class JpawClientCommandValidationTest {

    @Mock
    SocketClient socketClient;

    @Test
    void testSetValidatesOkResponse() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|set serviceA")).thenReturn("|s>OK");

        assertEquals("OK", client.set("serviceA"));
    }

    static Stream<Arguments> unexpectedServerResponses() {
        return Stream.of(
                Arguments.of("|set serviceA", "|s>NO", (ClientCall) client -> client.set("serviceA")),
                Arguments.of("|get serviceA", "|s>ERROR: Invalid service name", (ClientCall)
                        client -> client.get("serviceA")),
                Arguments.of(
                        "|del serviceA", "|s>ERROR: Delete failed", (ClientCall) client -> client.delete("serviceA")));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("unexpectedServerResponses")
    void testCommandsRejectUnexpectedServerResponses(String command, String response, ClientCall call)
            throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand(command)).thenReturn(response);

        assertThrows(IOException.class, () -> call.call(client));
    }

    @Test
    void testGetReturnsNullForMissingKey() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|get missing")).thenReturn("|s>ERROR: Key not found");

        assertTrue(client.get("missing").isEmpty());
    }

    @Test
    void testGetDecodesPublicKey() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        var keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        byte[] encodedKey = keyPair.getPublic().getEncoded();
        when(socketClient.sendCommand("|get serviceA"))
                .thenReturn("|s>" + Base64.getEncoder().encodeToString(encodedKey));

        PublicKey key = client.get("serviceA").orElseThrow();
        ;
        assertEquals("RSA", key.getAlgorithm());
        assertArrayEquals(encodedKey, key.getEncoded());
    }

    @ParameterizedTest
    @ValueSource(strings = {"|s>", "|s>!bad-base64", "|s>YWJj", "|ms>publicKey:YWJj", "|i>100", "ERROR: Key not found"})
    void testGetRejectsMalformedResponses(String response) throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|get serviceA")).thenReturn(response);

        var error = assertThrows(IOException.class, () -> client.get("serviceA"));
        assertEquals("Malformed public key response from server.", error.getMessage());
    }

    @Test
    void testGetRejectsPrivateKeyAsPublicKey() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        var keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        var encodedKey = Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded());
        when(socketClient.sendCommand("|get serviceA")).thenReturn("|s>" + encodedKey);

        assertThrows(IOException.class, () -> client.get("serviceA"));
    }

    @Test
    void testGetPropagatesCommunicationFailures() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        var failure = new EOFException();
        when(socketClient.sendCommand("|get serviceA")).thenThrow(failure);

        assertSame(failure, assertThrows(IOException.class, () -> client.get("serviceA")));
    }

    @Test
    void testDeleteValidatesOkResponse() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|del serviceA")).thenReturn("|s>OK");

        assertTrue(client.delete("serviceA"));
    }

    @Test
    void testProtocolVersionUsesVersionCommand() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|version")).thenReturn("|s>CANISP/1");

        assertEquals("CANISP/1", client.protocolVersion());
        verify(socketClient).sendCommand("|version");
    }

    @Test
    void testHealthValidatesOkResponse() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|health")).thenReturn("|s>OK");

        assertEquals("OK", client.health());
    }

    @ParameterizedTest
    @NullAndEmptySource
    void decryptRejectsNullOrEmptyDataBeforeSending(byte[] data) {
        JpawClient client = new JpawClient(socketClient);
        assertThrows(IllegalArgumentException.class, () -> client.decrypt("serviceA", data));
        verifyNoInteractions(socketClient);
    }

    @Test
    void decryptWrapsMalformedBase64Response() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand(org.mockito.ArgumentMatchers.startsWith("|decrypt serviceA ")))
                .thenReturn("|s>!bad-base64");

        var error = assertThrows(IOException.class, () -> client.decrypt("serviceA", new byte[] {1}));
        assertEquals("Malformed decrypted payload response from server.", error.getMessage());
    }

    static Stream<String> invalidServiceNames() {
        return Stream.of(" ", "service A", "service\tA", "service\nA", "service|A", "service:A", "a".repeat(129));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @MethodSource("invalidServiceNames")
    void testKeyCommandsRejectInvalidServiceNamesBeforeSending(String serviceName) {
        JpawClient client = new JpawClient(socketClient);

        assertRejectsInvalidServiceName(() -> client.set(serviceName));
        assertRejectsInvalidServiceName(() -> client.get(serviceName));
        assertRejectsInvalidServiceName(() -> client.decrypt(serviceName, new byte[] {1, 2, 3}));
        assertRejectsInvalidServiceName(() -> client.delete(serviceName));

        verifyNoInteractions(socketClient);
    }

    private void assertRejectsInvalidServiceName(ThrowingCall call) {
        assertThrows(IllegalArgumentException.class, call::run);
    }

    @FunctionalInterface
    private interface ThrowingCall {
        void run() throws Exception;
    }

    @FunctionalInterface
    private interface ClientCall {
        void call(JpawClient client) throws Exception;
    }
}
