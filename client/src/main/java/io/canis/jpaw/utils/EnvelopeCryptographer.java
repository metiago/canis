package io.canis.jpaw.utils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public final class EnvelopeCryptographer {

    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_ALGORITHM = "AES";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final byte[] HYBRID_ENVELOPE_MAGIC = "CANISHYB1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SIGNED_ENVELOPE_MAGIC = "CANISHYB2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SIGNED_PAYLOAD_MAGIC = "CANISSIG1".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_SIGNATURE_LENGTH_BYTES = 4096;
    private static final int AES_KEY_LENGTH_BITS = 256;
    private static final int GCM_NONCE_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BYTES = 16;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final OAEPParameterSpec RSA_OAEP_PARAMETER_SPEC =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final PSSParameterSpec SIGNATURE_PARAMETER_SPEC =
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);

    private EnvelopeCryptographer() {}

    @FunctionalInterface
    public interface DataKeyDecryptor {
        byte[] decrypt(byte[] encryptedDataKey) throws IOException;
    }

    public static void encryptFile(File inputFile, File outputFile, PublicKey publicKey)
            throws IOException, GeneralSecurityException {

        byte[] plaintext = Files.readAllBytes(inputFile.toPath());
        byte[] envelope = encryptHybridEnvelope(plaintext, publicKey, HYBRID_ENVELOPE_MAGIC);
        Files.write(outputFile.toPath(), envelope);
    }

    /** Encrypts a locally signed file for a recipient. The signing key is supplied by the caller, not CANIS. */
    public static void encryptSignedFile(File inputFile, File outputFile, PublicKey recipientKey, PrivateKey signingKey)
            throws IOException, GeneralSecurityException {
        byte[] plaintext = Files.readAllBytes(inputFile.toPath());
        byte[] signedPayload = signPayload(plaintext, signingKey);
        Files.write(outputFile.toPath(), encryptHybridEnvelope(signedPayload, recipientKey, SIGNED_ENVELOPE_MAGIC));
    }

    public static void decryptFile(File inputFile, File outputFile, DataKeyDecryptor dataKeyDecryptor)
            throws IOException, GeneralSecurityException {

        byte[] envelopeBytes = Files.readAllBytes(inputFile.toPath());
        byte[] plaintext = decryptHybridEnvelope(envelopeBytes, dataKeyDecryptor, HYBRID_ENVELOPE_MAGIC);
        Files.write(outputFile.toPath(), plaintext);
    }

    /** Verifies the locally supplied trusted sender key before writing any plaintext. */
    public static void decryptSignedFile(
            File inputFile, File outputFile, DataKeyDecryptor dataKeyDecryptor, PublicKey trustedSenderKey)
            throws IOException, GeneralSecurityException {
        byte[] envelopeBytes = Files.readAllBytes(inputFile.toPath());
        byte[] signedPayload = decryptHybridEnvelope(envelopeBytes, dataKeyDecryptor, SIGNED_ENVELOPE_MAGIC);
        byte[] plaintext = verifySignedPayload(signedPayload, trustedSenderKey);
        Files.write(outputFile.toPath(), plaintext);
    }

    private static byte[] encryptHybridEnvelope(byte[] plaintext, PublicKey publicKey, byte[] envelopeMagic)
            throws GeneralSecurityException, IOException {

        SecretKey dataKey = generateDataEncryptionKey();
        byte[] nonce = new byte[GCM_NONCE_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, dataKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
        byte[] ciphertextWithTag = cipher.doFinal(plaintext);

        int ciphertextLength = ciphertextWithTag.length - GCM_TAG_LENGTH_BYTES;
        byte[] ciphertext = Arrays.copyOf(ciphertextWithTag, ciphertextLength);
        byte[] tag = Arrays.copyOfRange(ciphertextWithTag, ciphertextLength, ciphertextWithTag.length);
        byte[] encryptedDataKey = encryptDataKey(dataKey.getEncoded(), publicKey);

        try (ByteArrayOutputStream output = new ByteArrayOutputStream();
                DataOutputStream envelope = new DataOutputStream(output)) {
            envelope.write(envelopeMagic);
            envelope.writeInt(encryptedDataKey.length);
            envelope.writeInt(nonce.length);
            envelope.writeInt(ciphertext.length);
            envelope.writeInt(tag.length);
            envelope.write(encryptedDataKey);
            envelope.write(nonce);
            envelope.write(ciphertext);
            envelope.write(tag);
            return output.toByteArray();
        }
    }

    private static byte[] decryptHybridEnvelope(byte[] envelopeBytes, DataKeyDecryptor decryptor, byte[] expectedMagic)
            throws IOException, GeneralSecurityException {

        try (DataInputStream envelope = new DataInputStream(new ByteArrayInputStream(envelopeBytes))) {
            byte[] magic = new byte[expectedMagic.length];
            envelope.readFully(magic);
            if (!Arrays.equals(magic, expectedMagic)) {
                throw new IOException("Invalid CANIS envelope.");
            }

            int encryptedDataKeyLength = envelope.readInt();
            int nonceLength = envelope.readInt();
            int ciphertextLength = envelope.readInt();
            int tagLength = envelope.readInt();
            validateHybridEnvelopeLengths(
                    envelopeBytes.length, encryptedDataKeyLength, nonceLength, ciphertextLength, tagLength);

            byte[] encryptedDataKey = new byte[encryptedDataKeyLength];
            byte[] nonce = new byte[nonceLength];
            byte[] ciphertext = new byte[ciphertextLength];
            byte[] tag = new byte[tagLength];
            envelope.readFully(encryptedDataKey);
            envelope.readFully(nonce);
            envelope.readFully(ciphertext);
            envelope.readFully(tag);

            byte[] dataKeyBytes = decryptor.decrypt(encryptedDataKey);
            try {
                SecretKey dataKey = new SecretKeySpec(dataKeyBytes, AES_ALGORITHM);
                byte[] ciphertextWithTag = new byte[ciphertext.length + tag.length];
                System.arraycopy(ciphertext, 0, ciphertextWithTag, 0, ciphertext.length);
                System.arraycopy(tag, 0, ciphertextWithTag, ciphertext.length, tag.length);

                Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                cipher.init(Cipher.DECRYPT_MODE, dataKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
                return cipher.doFinal(ciphertextWithTag);
            } finally {
                Arrays.fill(dataKeyBytes, (byte) 0);
            }
        }
    }

    private static byte[] signPayload(byte[] plaintext, PrivateKey signingKey)
            throws GeneralSecurityException, IOException {
        Signature signer = Signature.getInstance("RSASSA-PSS");
        signer.initSign(signingKey);
        signer.setParameter(SIGNATURE_PARAMETER_SPEC);
        updateSignature(signer, plaintext);
        byte[] signature = signer.sign();
        if (signature.length == 0 || signature.length > MAX_SIGNATURE_LENGTH_BYTES) {
            throw new GeneralSecurityException("Invalid signing key size.");
        }
        try (ByteArrayOutputStream output = new ByteArrayOutputStream();
                DataOutputStream signed = new DataOutputStream(output)) {
            signed.write(SIGNED_PAYLOAD_MAGIC);
            signed.writeInt(signature.length);
            signed.writeInt(plaintext.length);
            signed.write(signature);
            signed.write(plaintext);
            return output.toByteArray();
        }
    }

    private static byte[] verifySignedPayload(byte[] signedPayload, PublicKey trustedSenderKey)
            throws IOException, GeneralSecurityException {
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(signedPayload))) {
            byte[] magic = new byte[SIGNED_PAYLOAD_MAGIC.length];
            input.readFully(magic);
            if (!Arrays.equals(magic, SIGNED_PAYLOAD_MAGIC)) {
                throw new IOException("Invalid signed CANIS payload.");
            }
            int signatureLength = input.readInt();
            int plaintextLength = input.readInt();
            long expectedLength = SIGNED_PAYLOAD_MAGIC.length + 2L * Integer.BYTES + signatureLength + plaintextLength;
            if (signatureLength <= 0
                    || signatureLength > MAX_SIGNATURE_LENGTH_BYTES
                    || plaintextLength < 0
                    || expectedLength != signedPayload.length) {
                throw new IOException("Invalid signed CANIS payload lengths.");
            }
            byte[] signatureBytes = new byte[signatureLength];
            byte[] plaintext = new byte[plaintextLength];
            input.readFully(signatureBytes);
            input.readFully(plaintext);
            Signature verifier = Signature.getInstance("RSASSA-PSS");
            verifier.initVerify(trustedSenderKey);
            verifier.setParameter(SIGNATURE_PARAMETER_SPEC);
            updateSignature(verifier, plaintext);
            if (!verifier.verify(signatureBytes)) {
                throw new GeneralSecurityException("CANIS file signature verification failed.");
            }
            return plaintext;
        }
    }

    private static void updateSignature(Signature signature, byte[] plaintext) throws GeneralSecurityException {
        signature.update(SIGNED_PAYLOAD_MAGIC);
        signature.update(new byte[] {
            (byte) (plaintext.length >>> 24),
            (byte) (plaintext.length >>> 16),
            (byte) (plaintext.length >>> 8),
            (byte) plaintext.length
        });
        signature.update(plaintext);
    }

    private static byte[] encryptDataKey(byte[] dataKey, PublicKey publicKey) throws GeneralSecurityException {

        Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, RSA_OAEP_PARAMETER_SPEC);
        return cipher.doFinal(dataKey);
    }

    private static SecretKey generateDataEncryptionKey() throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(AES_ALGORITHM);
        keyGenerator.init(AES_KEY_LENGTH_BITS);
        return keyGenerator.generateKey();
    }

    private static void validateHybridEnvelopeLengths(
            int envelopeLength, int encryptedDataKeyLength, int nonceLength, int ciphertextLength, int tagLength)
            throws IOException {

        if (encryptedDataKeyLength <= 0) {
            throw new IOException("Invalid hybrid envelope: encrypted data key is missing.");
        }
        if (nonceLength != GCM_NONCE_LENGTH_BYTES) {
            throw new IOException("Invalid hybrid envelope: unexpected nonce length.");
        }
        if (ciphertextLength < 0) {
            throw new IOException("Invalid hybrid envelope: ciphertext length is negative.");
        }
        if (tagLength != GCM_TAG_LENGTH_BYTES) {
            throw new IOException("Invalid hybrid envelope: unexpected authentication tag length.");
        }

        long headerLength = HYBRID_ENVELOPE_MAGIC.length + (4L * Integer.BYTES);
        long expectedLength = headerLength + encryptedDataKeyLength + nonceLength + ciphertextLength + tagLength;
        if (expectedLength != envelopeLength) {
            throw new IOException("Invalid hybrid envelope: length fields do not match payload.");
        }
    }
}
