package io.canis.jpaw.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class JpawClientFileEncryptionTest {

    @Mock
    SocketClient socketClient;

    @Test
    void testProtocolVersionUsesVersionCommand() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand(eq("|version"))).thenReturn("|s>CANISP/1");

        assertEquals("CANISP/1", client.protocolVersion());
        verify(socketClient).sendCommand("|version");
    }

    @Test
    void testGetReturnsNullForMissingKey() throws Exception {
        JpawClient client = new JpawClient(socketClient);
        when(socketClient.sendCommand("|get missing")).thenReturn("|s>ERROR: Key not found");

        assertNull(client.get("missing"));
    }
}
