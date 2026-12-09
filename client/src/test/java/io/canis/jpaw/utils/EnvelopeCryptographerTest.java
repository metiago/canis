package io.canis.jpaw.utils;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EnvelopeCryptographerTest {

    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec RSA_OAEP_PARAMETER_SPEC =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    @TempDir
    Path tempDir;

    @Test
    void encryptsAndDecryptsFileEnvelopeUsingDataKeyCallback() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Path input = tempDir.resolve("plain.txt");
        Path encrypted = tempDir.resolve("plain.canis");
        Path decrypted = tempDir.resolve("plain.dec.txt");
        byte[] original = "file envelope content\n".repeat(200).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Files.write(input, original);

        EnvelopeCryptographer.encryptFile(input.toFile(), encrypted.toFile(), keyPair.getPublic());
        EnvelopeCryptographer.decryptFile(
                encrypted.toFile(),
                decrypted.toFile(),
                encryptedDataKey -> decryptDataKeyForTest(encryptedDataKey, keyPair.getPrivate()));

        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void decryptsEnvelopeAndPassesWrappedKeyToCallback() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Path input = tempDir.resolve("input.bin");
        Path encrypted = tempDir.resolve("input.canis");
        Path decrypted = tempDir.resolve("output.bin");
        byte[] original = {0, 1, 2, (byte) 0xff, 4};
        Files.write(input, original);
        EnvelopeCryptographer.encryptFile(input.toFile(), encrypted.toFile(), keyPair.getPublic());

        EnvelopeCryptographer.decryptFile(encrypted.toFile(), decrypted.toFile(), encryptedDataKey -> {
            assertEquals(256, encryptedDataKey.length);
            return decryptDataKeyForTest(encryptedDataKey, keyPair.getPrivate());
        });

        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    private KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private byte[] decryptDataKey(byte[] encryptedDataKey, PrivateKey privateKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, privateKey, RSA_OAEP_PARAMETER_SPEC);
        return cipher.doFinal(encryptedDataKey);
    }

    private byte[] decryptDataKeyForTest(byte[] encryptedDataKey, PrivateKey privateKey) throws IOException {
        try {
            return decryptDataKey(encryptedDataKey, privateKey);
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }
}
