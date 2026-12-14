package io.canis.auth;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import io.canis.net.BoundedLineReader;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Optional;
import java.util.stream.Stream;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class LoginAuthenticatorTest {
    private final LoginAuthenticator authenticator = new LoginAuthenticator("user", "secret");

    static Stream<Arguments> authenticationCases() {
        String validLogin = "|login user:secret\n";
        return Stream.of(
                Arguments.of(
                        "valid credentials and certificate CN",
                        validLogin,
                        "CN=app-a",
                        Optional.of("app-a"),
                        "Authentication successful"),
                Arguments.of(
                        "certificate without CN", validLogin, "O=example", Optional.empty(), "Authentication failed"),
                Arguments.of("empty certificate CN", validLogin, "CN=", Optional.empty(), "Authentication failed"),
                Arguments.of(
                        "invalid certificate CN", validLogin, "CN=app a", Optional.empty(), "Authentication failed"),
                Arguments.of(
                        "wrong credentials",
                        "|login user:wrong\n",
                        "CN=app-a",
                        Optional.empty(),
                        "Authentication failed"),
                Arguments.of("missing login", "|health\n", "CN=app-a", Optional.empty(), "Authentication failed"),
                Arguments.of(
                        "oversized login",
                        "|login " + "x".repeat(BoundedLineReader.MAX_LINE_CHARS) + "\n",
                        "CN=app-a",
                        Optional.empty(),
                        "Request too large"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("authenticationCases")
    void authenticatesOnlyValidLoginWithValidCertificateCn(
            String description, String input, String subject, Optional<String> expected, String response)
            throws Exception {
        assertAuthentication(input, subject, expected, response);
    }

    private void assertAuthentication(String input, String subject, Optional<String> expected, String response)
            throws Exception {
        SSLSocket socket = mock(SSLSocket.class);
        when(socket.getRemoteSocketAddress()).thenReturn(new InetSocketAddress("127.0.0.1", 12345));
        SSLSession session = mock(SSLSession.class);
        X509Certificate certificate = mock(X509Certificate.class);
        when(socket.getSession()).thenReturn(session);
        when(session.getPeerCertificates()).thenReturn(new X509Certificate[] {certificate});
        when(certificate.getSubjectX500Principal()).thenReturn(new X500Principal(subject));

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        Optional<String> actual = authenticator.authenticate(
                socket, new BufferedReader(new StringReader(input)), new DataOutputStream(bytes));
        assertEquals(expected, actual);
        try (DataInputStream wire = new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            int length = wire.readInt();
            assertEquals(response, new String(wire.readNBytes(length), StandardCharsets.UTF_8));
            assertEquals(-1, wire.read());
        }
    }
}
