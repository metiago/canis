package io.canis.store;

import io.canis.crypto.Cryptographer;
import io.canis.crypto.SymmetricGenerator;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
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

    private static final Logger logger = LoggerFactory.getLogger(KeyValueStore.class);
    private static final int MAX_DATABASE_BYTES = 256 * 1024 * 1024;
    private Map<String, StoredKey> store;
    private final Path filePath;
    private final Path recoveryPath;
    private final Path keyPath;
    private final DatabaseBackupManager backupManager;
    private final SymmetricGenerator symmetricGenerator;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private byte[] expectedDigest;
    private Object expectedFileKey;
    private volatile boolean healthy = true;

    public KeyValueStore() {
        this("db.dat", System.getenv("CANIS_SECRET_KEY"));
    }

    public KeyValueStore(String filePath, String secretKeyPath) {
        this(filePath, secretKeyPath, null);
    }

    public KeyValueStore(String filePath, String secretKeyPath, DatabaseBackupManager backupManager) {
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
        this.backupManager = backupManager != null
                ? backupManager
                : DatabaseBackupManager.fromEnvironment(this.filePath, this.keyPath);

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
        byte[] plain = StoreSerializer.serialize(Map.of());
        try {
            return cipher.encrypt(plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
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
                    store = StoreSerializer.deserialize(decryptedData);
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
            byte[] serializedData = StoreSerializer.serialize(store);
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
            backupManager.backup(encryptedData);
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
            KeyPair pair = Cryptographer.generateRsaKeyPair();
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
