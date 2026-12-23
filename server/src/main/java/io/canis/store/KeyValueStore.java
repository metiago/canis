package io.canis.store;

import io.canis.crypto.Cryptographer;
import io.canis.crypto.SymmetricGenerator;
import io.canis.protocol.ServiceNameValidator;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class KeyValueStore implements AutoCloseable {

    private record StoredKey(String name, String publicKey, OffHeapSecret privateKey) {
        private Entry metadata() {
            return new Entry(name, publicKey);
        }
    }

    private static final Logger logger = LoggerFactory.getLogger(KeyValueStore.class);
    private static final byte[] STORE_MAGIC = "CANISDB1".getBytes(StandardCharsets.US_ASCII);
    private static final ValueLayout.OfInt BIG_ENDIAN_INT =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final int MAX_ENTRIES = 100_000;
    private static final int MAX_FIELD_BYTES = 1_000_000;
    private static final int MAX_DATABASE_BYTES = 256 * 1024 * 1024;
    private Map<String, StoredKey> store;
    private final Path filePath;
    private final Path recoveryPath;
    private final Path keyPath;
    private final SymmetricGenerator symmetricGenerator;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private byte[] expectedDigest;
    private Object expectedFileKey;
    private volatile boolean healthy = true;

    public KeyValueStore() {
        this("db.dat", System.getenv("CANIS_SECRET_KEY"));
    }

    public KeyValueStore(String filePath, String secretKeyPath) {
        this.symmetricGenerator = new SymmetricGenerator(secretKeyPath);
        if (filePath == null || filePath.isBlank()) {
            throw new IllegalStateException("CANIS database path is not configured");
        }
        try {
            this.filePath = Path.of(filePath).toAbsolutePath().normalize();
        } catch (InvalidPathException e) {
            throw new IllegalStateException("CANIS database path is invalid");
        }
        this.recoveryPath = this.filePath.resolveSibling(this.filePath.getFileName() + ".canis-recovery");
        this.keyPath = Path.of(secretKeyPath).toAbsolutePath().normalize();
        this.store = new ConcurrentHashMap<>();
        loadFromFile();
    }

    /** Explicit, one-time initialization. Refuses to replace any existing database. */
    public static void initialize(String filePath, String secretKeyPath) {
        Path database = resolveDatabasePath(filePath);
        SymmetricGenerator cipher = new SymmetricGenerator(secretKeyPath);

        try {
            requireNoRecoveryFile(database.resolveSibling(database.getFileName() + ".canis-recovery"));
            byte[] encryptedHeader = createEncryptedHeader(cipher);
            writeNewDatabaseFile(database, encryptedHeader);
            logger.info("CANIS database explicitly initialized");
        } catch (Exception e) {
            logger.error("CANIS database initialization rejected");
            throw new IllegalStateException("Unable to initialize CANIS database");
        }
    }

    private static Path resolveDatabasePath(String filePath) {
        if (filePath == null || filePath.isBlank()) {
            throw new IllegalStateException("CANIS database path is invalid");
        }
        try {
            return Path.of(filePath).toAbsolutePath().normalize();
        } catch (InvalidPathException e) {
            throw new IllegalStateException("CANIS database path is invalid");
        }
    }

    private static byte[] createEncryptedHeader(SymmetricGenerator cipher) throws Exception {
        byte[] plain = new byte[STORE_MAGIC.length + Integer.BYTES];
        System.arraycopy(STORE_MAGIC, 0, plain, 0, STORE_MAGIC.length);
        return cipher.encrypt(plain);
    }

    private static void writeNewDatabaseFile(Path database, byte[] data) throws IOException {
        try (FileChannel output = FileChannel.open(
                database, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer buffer = ByteBuffer.wrap(data);
            while (buffer.hasRemaining()) {
                output.write(buffer);
            }
            output.force(true);
        }
    }

    /** Confirms that an injected store uses the configured key path and remains ready. */
    public void verifyConfiguration(Path configuredKeyPath) {
        if (configuredKeyPath == null
                || !keyPath.equals(configuredKeyPath.toAbsolutePath().normalize())
                || !symmetricGenerator.matchesKeyFile(configuredKeyPath.toString())) {
            throw new IllegalStateException("CANIS database key configuration mismatch");
        }
        ensureHealthy();
    }

    public boolean isHealthy() {
        return healthy;
    }

    private void loadFromFile() {
        lock.writeLock().lock();
        try {
            try {
                byte[] encryptedData = readDatabase();
                byte[] decryptedData = symmetricGenerator.decrypt(encryptedData);
                try {
                    store = deserializeVersionedStore(decryptedData);
                } finally {
                    Arrays.fill(decryptedData, (byte) 0);
                }
                remember(encryptedData);
            } catch (Exception e) {
                for (StoredKey entry : store.values()) {
                    entry.privateKey().close();
                }
                store.clear();
                logger.error("CANIS database startup rejected: missing, unreadable, or invalid database");
                throw new IllegalStateException("Unable to load CANIS database; recovery required");
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    private void saveToFile() {
        Path temporary = null;
        boolean oldDatabaseMoved = false;
        boolean recoveryReserved = false;

        try {
            ensureHealthy();
            byte[] serializedData = serializeStore(store);
            byte[] encryptedData;
            try {
                encryptedData = symmetricGenerator.encrypt(serializedData);
            } finally {
                Arrays.fill(serializedData, (byte) 0);
            }
            temporary = Files.createTempFile(filePath.getParent(), ".canis-db-", ".tmp");
            try (FileChannel output =
                    FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer bytes = ByteBuffer.wrap(encryptedData);
                while (bytes.hasRemaining()) {
                    output.write(bytes);
                }
                output.force(true);
            }
            ensureHealthy();
            Files.createFile(recoveryPath);
            recoveryReserved = true;
            moveExistingDatabase(filePath, recoveryPath);
            oldDatabaseMoved = true;
            Files.move(temporary, filePath, StandardCopyOption.ATOMIC_MOVE);
            remember(encryptedData);
            Files.delete(recoveryPath);

        } catch (Exception e) {
            if (recoveryReserved && !oldDatabaseMoved) {
                try {
                    Files.deleteIfExists(recoveryPath);
                } catch (IOException cleanupFailure) {
                    logger.warn("CANIS database recovery reservation cleanup failed");
                }
            }
            fail("save_failed");
        } finally {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException e) {
                    logger.warn("CANIS database temporary file cleanup failed");
                }
            }
        }
    }

    static void moveExistingDatabase(Path database, Path recovery) throws IOException {
        Files.move(database, recovery, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    public void ensureHealthy() {
        lock.readLock().lock();
        try {
            if (!healthy) {
                throw new IllegalStateException("CANIS database unavailable; recovery required");
            }
            byte[] current = readDatabase();
            if (!MessageDigest.isEqual(expectedDigest, digest(current))
                    || (expectedFileKey != null && !expectedFileKey.equals(fileKey()))) {
                fail("changed_database");
            }
        } catch (IOException | SecurityException e) {
            fail("missing_or_unreadable_database");
        } finally {
            lock.readLock().unlock();
        }
    }

    private byte[] readDatabase() throws IOException {
        requireNoRecoveryFile(recoveryPath);
        BasicFileAttributes before =
                Files.readAttributes(filePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!before.isRegularFile() || before.size() == 0 || before.size() > MAX_DATABASE_BYTES) {
            throw new IOException("Invalid database file type");
        }
        byte[] data;
        try (var input = Files.newInputStream(filePath, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            data = input.readNBytes(MAX_DATABASE_BYTES + 1);
        }
        BasicFileAttributes after =
                Files.readAttributes(filePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!after.isRegularFile()
                || data.length == 0
                || data.length > MAX_DATABASE_BYTES
                || after.size() != data.length
                || (before.fileKey() != null && !before.fileKey().equals(after.fileKey()))) {
            throw new IOException("Database changed while reading");
        }
        return data;
    }

    private static void requireNoRecoveryFile(Path recovery) throws IOException {
        try {
            Files.readAttributes(recovery, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            throw new IOException("Database recovery required");
        } catch (NoSuchFileException _) {
            // A confirmed absent recovery file is the only state that permits normal operation.
        }
    }

    private Object fileKey() throws IOException {
        return Files.readAttributes(filePath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
                .fileKey();
    }

    private void remember(byte[] encrypted) throws IOException {
        expectedDigest = digest(encrypted);
        expectedFileKey = fileKey();
    }

    private static byte[] digest(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Required database digest unavailable");
        }
    }

    private void fail(String category) {
        healthy = false;
        logger.error("CANIS database entered recovery-required state: {}", category);
        throw new IllegalStateException("CANIS database unavailable; recovery required");
    }

    /** Creates an entry only when the key is absent, without replacing existing key material. */
    public boolean create(String key) throws NoSuchAlgorithmException {
        lock.writeLock().lock();
        try {
            ensureHealthy();
            if (store.containsKey(key)) {
                return false;
            }
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            StoredKey value = new StoredKey(
                    key,
                    Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()),
                    new OffHeapSecret(pair.getPrivate().getEncoded()));
            store.put(key, value);
            try {
                saveToFile();
            } catch (RuntimeException e) {
                store.remove(key);
                value.privateKey().close();
                throw e;
            }
            return true;
        } finally {
            lock.writeLock().unlock();
        }
    }

    public Entry get(String key) {
        lock.readLock().lock();
        try {
            ensureHealthy();
            StoredKey value = store.get(key);
            return value == null ? null : value.metadata();
        } finally {
            lock.readLock().unlock();
        }
    }

    public void delete(String key) {
        lock.writeLock().lock();
        try {
            ensureHealthy();
            StoredKey removed = store.remove(key);
            try {
                saveToFile();
            } catch (RuntimeException e) {
                if (removed != null) {
                    store.put(key, removed);
                }
                throw e;
            }
            if (removed != null) {
                removed.privateKey().close();
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public List<Entry> list() throws IOException {
        lock.readLock().lock();
        try {
            ensureHealthy();
            List<Entry> result = new ArrayList<>();
            for (StoredKey value : store.values()) {
                result.add(value.metadata());
            }
            return result;
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Decrypts with a stored key without returning its private material. */
    public byte[] decrypt(String key, byte[] encryptedData) throws GeneralSecurityException {
        if (encryptedData == null || encryptedData.length == 0) {
            throw new GeneralSecurityException("Invalid encrypted input");
        }
        lock.readLock().lock();
        try {
            ensureHealthy();
            StoredKey value = store.get(key);

            if (value == null) {
                throw new NoSuchElementException("Key not found");
            }

            try {
                byte[] encoded = value.privateKey().copyToHeap();
                try {
                    PrivateKey privateKey =
                            KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(encoded));
                    return Cryptographer.decrypt(encryptedData, privateKey);
                } finally {
                    Arrays.fill(encoded, (byte) 0);
                }
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                throw new GeneralSecurityException("Unable to decrypt with stored key");
            }
        } finally {
            lock.readLock().unlock();
        }
    }

    private byte[] serializeStore(Map<String, StoredKey> map) throws IOException {
        List<byte[][]> encodedEntries = new ArrayList<>(map.size());
        try {
            long totalSize = (long) STORE_MAGIC.length + Integer.BYTES;
            for (Map.Entry<String, StoredKey> mapEntry : map.entrySet()) {
                StoredKey entry = mapEntry.getValue();
                byte[][] fields = new byte[4][];
                encodedEntries.add(fields);
                fields[0] = encodeUtf8(mapEntry.getKey());
                fields[1] = encodeUtf8(entry.name());
                fields[2] = encodeUtf8(entry.publicKey());
                fields[3] = entry.privateKey().encodeBase64Bytes();
                for (byte[] field : fields) {
                    totalSize += Integer.BYTES + (field == null ? 0L : field.length);
                }
            }
            if (totalSize > Integer.MAX_VALUE) {
                throw new IOException("Serialized CANIS store exceeds maximum size");
            }
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment buf = arena.allocate(totalSize);
                try {
                    long offset = 0;
                    MemorySegment.copy(STORE_MAGIC, 0, buf, ValueLayout.JAVA_BYTE, offset, STORE_MAGIC.length);
                    offset += STORE_MAGIC.length;
                    buf.set(BIG_ENDIAN_INT, offset, encodedEntries.size());
                    offset += Integer.BYTES;
                    for (byte[][] fields : encodedEntries) {
                        for (byte[] field : fields) {
                            offset = writeBytes(buf, offset, field);
                        }
                    }
                    return buf.toArray(ValueLayout.JAVA_BYTE);
                } finally {
                    buf.fill((byte) 0);
                }
            }
        } finally {
            for (byte[][] fields : encodedEntries) {
                for (byte[] field : fields) {
                    if (field != null) {
                        Arrays.fill(field, (byte) 0);
                    }
                }
            }
        }
    }

    private static byte[] encodeUtf8(String value) {
        return value == null ? null : value.getBytes(StandardCharsets.UTF_8);
    }

    private static long writeBytes(MemorySegment buf, long offset, byte[] bytes) {
        if (bytes == null) {
            buf.set(BIG_ENDIAN_INT, offset, -1);
            return offset + Integer.BYTES;
        }
        buf.set(BIG_ENDIAN_INT, offset, bytes.length);
        offset += Integer.BYTES;
        if (bytes.length > 0) {
            MemorySegment.copy(bytes, 0, buf, ValueLayout.JAVA_BYTE, offset, bytes.length);
        }
        return offset + bytes.length;
    }

    private Map<String, StoredKey> deserializeVersionedStore(byte[] data) throws IOException {
        Map<String, StoredKey> result = new ConcurrentHashMap<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            byte[] magic = new byte[STORE_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, STORE_MAGIC)) {
                throw new IOException("Invalid CANIS store format.");
            }

            int count = in.readInt();
            if (count < 0 || count > MAX_ENTRIES) {
                throw new IOException("Invalid CANIS store entry count: " + count);
            }

            for (int i = 0; i < count; i++) {
                String key = readString(in);
                String name = readString(in);
                String publicKey = readString(in);
                byte[] privateKeyBase64 = readBytes(in);
                byte[] rawPrivateKey = null;
                OffHeapSecret secret = null;
                boolean stored = false;
                try {
                    if (key == null
                            || name == null
                            || publicKey == null
                            || privateKeyBase64 == null
                            || !key.equals(name)
                            || !ServiceNameValidator.isValid(name)) {
                        throw new IOException("Invalid CANIS store entry.");
                    }
                    try {
                        rawPrivateKey = Base64.getDecoder().decode(privateKeyBase64);
                    } catch (IllegalArgumentException e) {
                        throw new IOException("Invalid CANIS store RSA key pair");
                    }
                    validateKeyPair(publicKey, rawPrivateKey);
                    secret = new OffHeapSecret(rawPrivateKey);
                    if (result.putIfAbsent(key, new StoredKey(name, publicKey, secret)) != null) {
                        throw new IOException("Duplicate CANIS store entry");
                    }
                    stored = true;
                } finally {
                    if (privateKeyBase64 != null) {
                        Arrays.fill(privateKeyBase64, (byte) 0);
                    }
                    if (rawPrivateKey != null) {
                        Arrays.fill(rawPrivateKey, (byte) 0);
                    }
                    if (secret != null && !stored) {
                        secret.close();
                    }
                }
            }
            if (in.read() != -1) {
                throw new IOException("Trailing CANIS store data");
            }
            return result;
        } catch (Throwable t) {
            for (StoredKey entry : result.values()) {
                entry.privateKey().close();
            }
            result.clear();
            throw t;
        }
    }

    private String readString(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > MAX_FIELD_BYTES || length > in.available()) {
            return null;
        }
        byte[] bytes = new byte[length];
        in.readFully(bytes);
        return StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes))
                .toString();
    }

    private byte[] readBytes(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length == -1) {
            return null;
        }
        if (length < 0 || length > MAX_FIELD_BYTES || length > in.available()) {
            throw new IOException("Invalid CANIS store field length");
        }
        byte[] bytes = new byte[length];
        try {
            in.readFully(bytes);
            return bytes;
        } catch (IOException | RuntimeException e) {
            Arrays.fill(bytes, (byte) 0);
            throw e;
        }
    }

    private static void validateKeyPair(String publicEncoding, byte[] rawPrivateKey) throws IOException {
        byte[] publicBytes = null;
        byte[] canonicalPrivateBytes = null;
        try {
            publicBytes = Base64.getDecoder().decode(publicEncoding);
            KeyFactory factory = KeyFactory.getInstance("RSA");
            PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(publicBytes));
            PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(rawPrivateKey));
            canonicalPrivateBytes = privateKey.getEncoded();
            if (!(publicKey instanceof RSAPublicKey rsaPublic)
                    || !(privateKey instanceof RSAPrivateKey rsaPrivate)
                    || !rsaPublic.getModulus().equals(rsaPrivate.getModulus())
                    || !Arrays.equals(publicBytes, publicKey.getEncoded())
                    || !Arrays.equals(rawPrivateKey, canonicalPrivateBytes)) {
                throw new IOException("Invalid CANIS store RSA key pair");
            }
            Signature proof = Signature.getInstance("SHA256withRSA");
            proof.initSign(privateKey);
            proof.update(STORE_MAGIC);
            byte[] signature = proof.sign();
            proof.initVerify(publicKey);
            proof.update(STORE_MAGIC);
            if (!proof.verify(signature)) {
                throw new IOException("Invalid CANIS store RSA key pair");
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IOException("Invalid CANIS store RSA key pair");
        } finally {
            if (publicBytes != null) {
                Arrays.fill(publicBytes, (byte) 0);
            }
            if (canonicalPrivateBytes != null) {
                Arrays.fill(canonicalPrivateBytes, (byte) 0);
            }
        }
    }

    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            healthy = false;
            for (StoredKey entry : store.values()) {
                entry.privateKey().close();
            }
            store.clear();
        } finally {
            lock.writeLock().unlock();
        }
    }
}
