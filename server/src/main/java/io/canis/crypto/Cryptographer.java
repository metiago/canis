package io.canis.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public class Cryptographer {

    private static final String RSA_ALGORITHM = "RSA";
    private static final int RSA_KEY_SIZE_BITS = 2048;
    private static final String RSA_SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final byte[] RSA_KEY_PAIR_PROOF = "CANISDB1".getBytes(StandardCharsets.US_ASCII);
    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_ALGORITHM = "AES";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final byte[] HYBRID_ENVELOPE_MAGIC = "CANISHYB1".getBytes(StandardCharsets.US_ASCII);
    private static final int AES_KEY_LENGTH_BITS = 256;
    private static final int GCM_NONCE_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BYTES = 16;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final OAEPParameterSpec RSA_OAEP_PARAMETER_SPEC =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public static KeyPair generateRsaKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA_ALGORITHM);
        generator.initialize(RSA_KEY_SIZE_BITS);
        return generator.generateKeyPair();
    }

    public static void validateRsaKeyPair(String publicEncoding, String privateEncoding) throws IOException {
        byte[] publicBytes = null;
        byte[] privateBytes = null;
        byte[] canonicalPrivateBytes = null;
        try {
            if (publicEncoding == null || privateEncoding == null) {
                throw new IOException("Invalid CANIS store RSA key pair");
            }
            publicBytes = Base64.getDecoder().decode(publicEncoding);
            privateBytes = Base64.getDecoder().decode(privateEncoding);
            KeyFactory factory = KeyFactory.getInstance(RSA_ALGORITHM);
            PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(publicBytes));
            PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(privateBytes));
            canonicalPrivateBytes = privateKey.getEncoded();
            if (!(publicKey instanceof RSAPublicKey rsaPublic)
                    || !(privateKey instanceof RSAPrivateKey rsaPrivate)
                    || !rsaPublic.getModulus().equals(rsaPrivate.getModulus())
                    || !Arrays.equals(publicBytes, publicKey.getEncoded())
                    || !Arrays.equals(privateBytes, canonicalPrivateBytes)) {
                throw new IOException("Invalid CANIS store RSA key pair");
            }
            Signature proof = Signature.getInstance(RSA_SIGNATURE_ALGORITHM);
            proof.initSign(privateKey);
            proof.update(RSA_KEY_PAIR_PROOF);
            byte[] signature = proof.sign();
            proof.initVerify(publicKey);
            proof.update(RSA_KEY_PAIR_PROOF);
            if (!proof.verify(signature)) {
                throw new IOException("Invalid CANIS store RSA key pair");
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IOException("Invalid CANIS store RSA key pair");
        } finally {
            if (publicBytes != null) {
                Arrays.fill(publicBytes, (byte) 0);
            }
            if (privateBytes != null) {
                Arrays.fill(privateBytes, (byte) 0);
            }
            if (canonicalPrivateBytes != null) {
                Arrays.fill(canonicalPrivateBytes, (byte) 0);
            }
        }
    }

    public static byte[] decrypt(byte[] inputBytes, PrivateKey privateKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, privateKey, RSA_OAEP_PARAMETER_SPEC);
        return cipher.doFinal(inputBytes);
    }

    public static byte[] encrypt(byte[] inputBytes, PublicKey publicKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, RSA_OAEP_PARAMETER_SPEC);
        return cipher.doFinal(inputBytes);
    }

    public static void decryptFile(File inputFile, File outputFile, PrivateKey privateKey) throws Exception {
        byte[] inputBytes = Files.readAllBytes(inputFile.toPath());
        if (!isHybridEnvelope(inputBytes)) {
            throw new IOException("Invalid CANIS file envelope.");
        }

        Files.write(outputFile.toPath(), decryptHybridEnvelope(inputBytes, privateKey));
    }

    public static void encryptFile(File inputFile, File outputFile, PublicKey publicKey) throws Exception {
        byte[] inputBytes = Files.readAllBytes(inputFile.toPath());
        byte[] outputBytes = encryptHybridEnvelope(inputBytes, publicKey);
        Files.write(outputFile.toPath(), outputBytes);
    }

    private static byte[] encryptHybridEnvelope(byte[] plaintext, PublicKey publicKey) throws Exception {
        SecretKey dataKey = generateDataEncryptionKey();
        byte[] nonce = new byte[GCM_NONCE_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, dataKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
        byte[] ciphertextWithTag = cipher.doFinal(plaintext);

        int ciphertextLength = ciphertextWithTag.length - GCM_TAG_LENGTH_BYTES;
        byte[] ciphertext = Arrays.copyOf(ciphertextWithTag, ciphertextLength);
        byte[] tag = Arrays.copyOfRange(ciphertextWithTag, ciphertextLength, ciphertextWithTag.length);
        byte[] encryptedDataKey = encrypt(dataKey.getEncoded(), publicKey);

        try (ByteArrayOutputStream output = new ByteArrayOutputStream();
                DataOutputStream envelope = new DataOutputStream(output)) {
            envelope.write(HYBRID_ENVELOPE_MAGIC);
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

    private static byte[] decryptHybridEnvelope(byte[] envelopeBytes, PrivateKey privateKey) throws Exception {
        try (DataInputStream envelope = new DataInputStream(new ByteArrayInputStream(envelopeBytes))) {
            byte[] magic = new byte[HYBRID_ENVELOPE_MAGIC.length];
            envelope.readFully(magic);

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

            byte[] dataKeyBytes = decrypt(encryptedDataKey, privateKey);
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

    private static SecretKey generateDataEncryptionKey() throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(AES_ALGORITHM);
        keyGenerator.init(AES_KEY_LENGTH_BITS);
        return keyGenerator.generateKey();
    }

    private static boolean isHybridEnvelope(byte[] data) {
        if (data.length < HYBRID_ENVELOPE_MAGIC.length) {
            return false;
        }

        for (int i = 0; i < HYBRID_ENVELOPE_MAGIC.length; i++) {
            if (data[i] != HYBRID_ENVELOPE_MAGIC[i]) {
                return false;
            }
        }
        return true;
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
