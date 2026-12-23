package io.canis.auth;

import static io.canis.handlers.Cert.extractClientCn;
import static io.canis.handlers.Command.LOGIN;

import io.canis.audit.AuditEvent;
import io.canis.audit.AuditEvent.FailureCategory;
import io.canis.net.BoundedLineReader;
import io.canis.net.BoundedLineReader.LineTooLongException;
import io.canis.protocol.ServiceNameValidator;
import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import javax.net.ssl.SSLSocket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class LoginAuthenticator {

    private record LoginCredentials(String username, String password) {}

    private static final Logger logger = LoggerFactory.getLogger(LoginAuthenticator.class);

    private final String configuredUsername;
    private final String configuredPassword;

    public LoginAuthenticator(String username, String password) {
        this.configuredUsername = username;
        this.configuredPassword = password;
    }

    public Optional<String> authenticate(SSLSocket socket, BufferedReader in, DataOutputStream out) throws IOException {
        var remoteAddress = socket.getRemoteSocketAddress();
        String input;
        try {
            input = BoundedLineReader.readLine(in);
        } catch (LineTooLongException e) {
            logger.warn("Authentication request exceeded maximum size: {}", remoteAddress);
            AuditEvent.authenticationFailed(remoteAddress, FailureCategory.REQUEST_TOO_LARGE);
            sendResponse(out, "Request too large");
            return Optional.empty();
        }

        if (input == null || !isLoginCommand(input)) {
            logger.info("Authentication failed: missing or invalid login command");
            AuditEvent.authenticationFailed(remoteAddress, FailureCategory.MISSING_LOGIN);
            sendResponse(out, "Authentication failed");
            return Optional.empty();
        }

        Optional<LoginCredentials> credentials = parseLoginCredentials(input);
        if (credentials.isEmpty()) {
            logger.info("Invalid input format when authenticating: {}", remoteAddress);
            AuditEvent.authenticationFailed(remoteAddress, FailureCategory.INVALID_LOGIN_FORMAT);
            sendResponse(out, "Invalid input format");
            return Optional.empty();
        }

        var username = credentials.get().username();
        var password = credentials.get().password();

        if (isCredentialValid(username, password)) {
            String cn;
            try {
                cn = extractClientCn(socket);
                if (!ServiceNameValidator.isValid(cn)) {
                    throw new IllegalArgumentException("Invalid client certificate CN");
                }
            } catch (Exception e) {
                logger.warn("Authentication failed: invalid client certificate CN from {}", remoteAddress);
                AuditEvent.authenticationFailed(remoteAddress, FailureCategory.INVALID_CREDENTIALS);
                sendResponse(out, "Authentication failed");
                return Optional.empty();
            }

            logger.info("Authentication successful");
            AuditEvent.authenticationSucceeded(username, remoteAddress);
            sendResponse(out, "Authentication successful");
            return Optional.of(cn);
        }

        logger.info("Authentication failed: invalid credentials");
        AuditEvent.authenticationFailed(remoteAddress, FailureCategory.INVALID_CREDENTIALS);
        sendResponse(out, "Authentication failed");
        return Optional.empty();
    }

    private void sendResponse(DataOutputStream out, String response) throws IOException {
        var resp = response.getBytes(StandardCharsets.UTF_8);
        out.writeInt(resp.length);
        out.write(resp);
    }

    private boolean isCredentialValid(String username, String password) {
        return configuredUsername.equals(username) && configuredPassword.equals(password);
    }

    static Optional<LoginCredentials> parseLoginCredentials(String input) {
        if (!isLoginCommand(input)) {
            return Optional.empty();
        }

        String args = input.substring(LOGIN.length()).trim();
        int separator = args.indexOf(':');
        if (separator < 0) {
            return Optional.empty();
        }

        String username = args.substring(0, separator).trim();
        String password = args.substring(separator + 1).trim();
        if (username.isEmpty() || password.isEmpty()) {
            return Optional.empty();
        }

        return Optional.of(new LoginCredentials(username, password));
    }

    private static boolean isLoginCommand(String input) {
        return input != null && (input.equals(LOGIN) || input.startsWith(LOGIN + " "));
    }
}
