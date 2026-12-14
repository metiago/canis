package io.canis.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

public class EnvironmentLoaderTest {

    @Test
    void testLoadEnvironment() {
        Environment environment = EnvironmentLoader.loadEnvironment(validEnvironment());

        assertEquals("admin", environment.username());
        assertEquals("123", environment.password());
        assertEquals(3307, environment.port());
        assertEquals(Path.of("secret.txt"), environment.secretKeyPath());
    }

    // An empty value means the variable is removed.
    @ParameterizedTest(name = "{0} = [{1}]")
    @CsvSource({"CANIS_SECRET_KEY,", "CANIS_PORT, 70000", "CANIS_TLS_KEYSTORE,", "CANIS_TLS_TRUSTSTORE_PASSWORD, ' '"})
    void testLoadEnvironmentRejectsMissingOrInvalidValue(String key, String value) {
        Map<String, String> environment = validEnvironment();
        if (value == null) {
            environment.remove(key);
        } else {
            environment.put(key, value);
        }

        assertThrows(IllegalStateException.class, () -> EnvironmentLoader.loadEnvironment(environment));
    }

    @Test
    void testLoadEnvironmentRejectsInvalidMasterKeyPathWithoutEchoingIt() {
        Map<String, String> environment = validEnvironment();
        String invalid = "secret" + (char) 0 + "path";
        environment.put("CANIS_SECRET_KEY", invalid);

        IllegalStateException failure =
                assertThrows(IllegalStateException.class, () -> EnvironmentLoader.loadEnvironment(environment));
        assertFalse(failure.toString().contains(invalid));
        assertEquals("Invalid master key path", failure.getMessage());
    }

    private Map<String, String> validEnvironment() {
        Map<String, String> environment = new HashMap<>();
        environment.put("CANIS_USERNAME", "admin");
        environment.put("CANIS_PASSWORD", "123");
        environment.put("CANIS_SECRET_KEY", "secret.txt");
        environment.put("CANIS_PORT", "3307");
        environment.put("CANIS_TLS_KEYSTORE", "server.p12");
        environment.put("CANIS_TLS_KEYSTORE_PASSWORD", UUID.randomUUID().toString());
        environment.put("CANIS_TLS_TRUSTSTORE", "clients.p12");
        environment.put("CANIS_TLS_TRUSTSTORE_PASSWORD", UUID.randomUUID().toString());
        return environment;
    }
}
