package io.canis.jpaw.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.canis.jpaw.pojo.Environment;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

public class EnvironmentLoaderTest {

    @Test
    void testLoadEnvironment() {
        Environment environment = EnvironmentLoader.loadEnvironment(validEnvironment());

        assertEquals("admin", environment.username());
        assertEquals("123", environment.password());
        assertEquals("localhost", environment.host());
        assertEquals(3307, environment.port());
        assertEquals("client.p12", environment.tls().keyStore().toString());
    }

    @Test
    void testLoadEnvironmentUsesConfiguredServerHost() {
        Map<String, String> rawEnvironment = validEnvironment();
        rawEnvironment.put("CANIS_SERVER_HOST", "canis.internal");

        Environment environment = EnvironmentLoader.loadEnvironment(rawEnvironment);

        assertEquals("canis.internal", environment.host());
    }

    // An empty value means the variable is removed.
    @ParameterizedTest(name = "{0} = [{1}]")
    @CsvSource({"CANIS_SERVER_PORT,", "CANIS_CLIENT_TLS_TRUSTSTORE,", "CANIS_SERVER_PORT, zero"})
    void testLoadEnvironmentRejectsMissingOrInvalidValue(String key, String value) {
        Map<String, String> environment = validEnvironment();
        if (value == null) {
            environment.remove(key);
        } else {
            environment.put(key, value);
        }

        assertThrows(IllegalStateException.class, () -> EnvironmentLoader.loadEnvironment(environment));
    }

    private Map<String, String> validEnvironment() {
        Map<String, String> environment = new HashMap<>();
        environment.put("CANIS_USERNAME", "admin");
        environment.put("CANIS_PASSWORD", "123");
        environment.put("CANIS_SERVER_PORT", "3307");
        environment.put("CANIS_CLIENT_TLS_KEYSTORE", "client.p12");
        environment.put("CANIS_CLIENT_TLS_KEYSTORE_PASSWORD", "external-secret");
        environment.put("CANIS_CLIENT_TLS_TRUSTSTORE", "servers.p12");
        environment.put("CANIS_CLIENT_TLS_TRUSTSTORE_PASSWORD", "external-secret");
        return environment;
    }
}
