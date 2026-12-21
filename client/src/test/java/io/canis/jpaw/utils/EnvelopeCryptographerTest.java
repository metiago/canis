package io.canis.jpaw.utils;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class EnvelopeCryptographerTest {

    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec RSA_OAEP_PARAMETER_SPEC =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    @TempDir
    Path tempDir;

    static Stream<Arguments> payloads() {
        return Stream.of(
                Arguments.of(
                        "multi-block text",
                        "file envelope content\n".repeat(200).getBytes(StandardCharsets.UTF_8)),
                Arguments.of("short binary", new byte[] {0, 1, 2, (byte) 0xff, 4}));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("payloads")
    void encryptsAndDecryptsFileEnvelopeUsingWrappedDataKeyCallback(String description, byte[] original)
            throws Exception {
        KeyPair keyPair = generateKeyPair();
        Path input = tempDir.resolve("input.bin");
        Path encrypted = tempDir.resolve("input.canis");
        Path decrypted = tempDir.resolve("output.bin");
        Files.write(input, original);

        EnvelopeCryptographer.encryptFile(input.toFile(), encrypted.toFile(), keyPair.getPublic());
        EnvelopeCryptographer.decryptFile(encrypted.toFile(), decrypted.toFile(), encryptedDataKey -> {
            assertEquals(256, encryptedDataKey.length);
            return decryptDataKeyForTest(encryptedDataKey, keyPair.getPrivate());
        });

        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void signedFileRequiresTrustedSenderKeyAndDoesNotWriteOnVerificationFailure() throws Exception {
        KeyPair recipient = generateKeyPair();
        KeyPair sender = generateKeyPair();
        KeyPair otherSender = generateKeyPair();
        byte[] original = "signed client payload".getBytes(StandardCharsets.UTF_8);
        Path input = tempDir.resolve("signed-input.bin");
        Path encrypted = tempDir.resolve("signed.canis");
        Path decrypted = tempDir.resolve("signed-output.bin");
        Files.write(input, original);

        EnvelopeCryptographer.encryptSignedFile(
                input.toFile(), encrypted.toFile(), recipient.getPublic(), sender.getPrivate());
        EnvelopeCryptographer.DataKeyDecryptor decryptor =
                wrappedKey -> decryptDataKeyForTest(wrappedKey, recipient.getPrivate());

        assertThrows(
                GeneralSecurityException.class,
                () -> EnvelopeCryptographer.decryptSignedFile(
                        encrypted.toFile(), decrypted.toFile(), decryptor, otherSender.getPublic()));
        assertFalse(Files.exists(decrypted));

        EnvelopeCryptographer.decryptSignedFile(encrypted.toFile(), decrypted.toFile(), decryptor, sender.getPublic());
        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void signedAndUnsignedFormatsCannotBeReadByTheWrongApi() throws Exception {
        KeyPair recipient = generateKeyPair();
        KeyPair sender = generateKeyPair();
        Path input = tempDir.resolve("format-input.bin");
        Path unsigned = tempDir.resolve("unsigned.canis");
        Path signed = tempDir.resolve("signed-format.canis");
        Path output = tempDir.resolve("format-output.bin");
        Files.writeString(input, "payload");
        EnvelopeCryptographer.encryptFile(input.toFile(), unsigned.toFile(), recipient.getPublic());
        EnvelopeCryptographer.encryptSignedFile(
                input.toFile(), signed.toFile(), recipient.getPublic(), sender.getPrivate());
        EnvelopeCryptographer.DataKeyDecryptor decryptor =
                wrappedKey -> decryptDataKeyForTest(wrappedKey, recipient.getPrivate());

        assertThrows(
                IOException.class,
                () -> EnvelopeCryptographer.decryptSignedFile(
                        unsigned.toFile(), output.toFile(), decryptor, sender.getPublic()));
        assertThrows(
                IOException.class,
                () -> EnvelopeCryptographer.decryptFile(signed.toFile(), output.toFile(), decryptor));
        assertFalse(Files.exists(output));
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
