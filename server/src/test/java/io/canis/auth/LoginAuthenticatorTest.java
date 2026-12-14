package io.canis.auth;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import io.canis.net.BoundedLineReader;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Optional;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.Test;

class LoginAuthenticatorTest {
    private final LoginAuthenticator authenticator = new LoginAuthenticator("user", "secret");

    @Test
    void authenticatesAndReturnsCertificateCn() throws Exception {
        assertAuthentication("|login user:secret\n", "CN=app-a", Optional.of("app-a"), "Authentication successful");
    }

    @Test
    void rejectsCertificateWithoutCn() throws Exception {
        assertAuthentication("|login user:secret\n", "O=example", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsEmptyCertificateCn() throws Exception {
        assertAuthentication("|login user:secret\n", "CN=", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsInvalidCertificateCn() throws Exception {
        assertAuthentication("|login user:secret\n", "CN=app a", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsWrongCredentials() throws Exception {
        assertAuthentication("|login user:wrong\n", "CN=app-a", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsMissingLogin() throws Exception {
        assertAuthentication("|health\n", "CN=app-a", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsOversizedLogin() throws Exception {
        String input = "|login " + "x".repeat(BoundedLineReader.MAX_LINE_CHARS) + "\n";
        assertAuthentication(input, "CN=app-a", Optional.empty(), "Request too large");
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
