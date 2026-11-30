package io.canis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.canis.models.LoginCredentials;
import io.canis.net.BoundedLineReader;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.StringReader;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class LoginAuthenticatorTest {

    private final LoginAuthenticator authenticator = new LoginAuthenticator("serviceA", "secret");

    @Test
    void parsesLoginCredentials() {
        Optional<LoginCredentials> credentials = LoginAuthenticator.parseLoginCredentials("|login serviceA:secret");

        assertTrue(credentials.isPresent());
        assertEquals("serviceA", credentials.get().username());
        assertEquals("secret", credentials.get().password());
    }

    @Test
    void allowsColonInPassword() {
        Optional<LoginCredentials> credentials =
                LoginAuthenticator.parseLoginCredentials("|login serviceA:secret:with:colons");

        assertTrue(credentials.isPresent());
        assertEquals("serviceA", credentials.get().username());
        assertEquals("secret:with:colons", credentials.get().password());
    }

    @Test
    void rejectsMissingCredentials() {
        assertFalse(LoginAuthenticator.parseLoginCredentials(null).isPresent());
        assertFalse(LoginAuthenticator.parseLoginCredentials("|login").isPresent());
        assertFalse(LoginAuthenticator.parseLoginCredentials("|login ").isPresent());
        assertFalse(LoginAuthenticator.parseLoginCredentials("|login serviceA").isPresent());
    }

    @Test
    void rejectsEmptyUsernameOrPassword() {
        assertFalse(LoginAuthenticator.parseLoginCredentials("|login :secret").isPresent());
        assertFalse(LoginAuthenticator.parseLoginCredentials("|login serviceA:").isPresent());
        assertFalse(
                LoginAuthenticator.parseLoginCredentials("|login serviceA:   ").isPresent());
    }

    @Test
    void rejectsInvalidLoginCommand() {
        assertFalse(LoginAuthenticator.parseLoginCredentials("|health").isPresent());
        assertFalse(LoginAuthenticator.parseLoginCredentials("|loginserviceA:secret")
                .isPresent());
    }

    @Test
    void authenticatesAndReturnsServiceIdentity() throws Exception {
        assertAuthentication("|login serviceA:secret\n", Optional.of("serviceA"), "Authentication successful");
    }

    @Test
    void rejectsWrongCredentials() throws Exception {
        assertAuthentication("|login serviceA:wrong\n", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsOtherUsernameWithSamePassword() throws Exception {
        assertAuthentication("|login otherService:secret\n", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsMalformedLogin() throws Exception {
        assertAuthentication("|login serviceA\n", Optional.empty(), "Invalid input format");
    }

    @Test
    void requiresLoginAsFirstCommand() throws Exception {
        assertAuthentication("|health\n", Optional.empty(), "Authentication failed");
    }

    @Test
    void rejectsOversizedLoginRequest() throws Exception {
        String input = "|login " + "x".repeat(BoundedLineReader.MAX_LINE_CHARS) + "\n";
        assertAuthentication(input, Optional.empty(), "Request too large");
    }

    private void assertAuthentication(String input, Optional<String> expectedIdentity, String expectedResponse)
            throws Exception {
        var in = new BufferedReader(new StringReader(input));
        var response = new ByteArrayOutputStream();
        var out = new DataOutputStream(response);

        Optional<String> identity = authenticator.authenticate(new InetSocketAddress("localhost", 12345), in, out);

        assertEquals(expectedIdentity, identity);
        var wireResponse = new DataInputStream(new ByteArrayInputStream(response.toByteArray()));
        int length = wireResponse.readInt();
        assertEquals(expectedResponse, new String(wireResponse.readNBytes(length), StandardCharsets.UTF_8));
        assertEquals(-1, wireResponse.read());
    }
}
