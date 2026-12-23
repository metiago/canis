package io.canis.store;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.canis.MasterKeyTestSupport;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DatabaseBackupManagerTest {

    private static final String BACKUP_FILENAME_PATTERN = "db-\\d+-\\d+\\.dat";

    @TempDir
    Path tempDir;

    @Test
    void disabledBackupManagerCreatesNoDirectoriesOrFiles() throws Exception {
        byte[] payload = "disabled-snapshot".getBytes(StandardCharsets.UTF_8);

        DatabaseBackupManager disabled = DatabaseBackupManager.disabled();
        disabled.backup(payload);

        DatabaseBackupManager nullDirManager = DatabaseBackupManager.create(null, tempDir.resolve("master.key"), 3);
        nullDirManager.backup(payload);

        assertTrue(listFiles(tempDir).isEmpty());
    }

    @Test
    void basicBackupCreatesRestrictedDirectoryAndWritesExactPayload() throws Exception {
        Path backupDir = tempDir.resolve("backups");
        Path secretKey = tempDir.resolve("keys").resolve("master.key");

        DatabaseBackupManager manager = DatabaseBackupManager.create(backupDir, secretKey, 5);

        assertTrue(Files.isDirectory(backupDir, LinkOption.NOFOLLOW_LINKS));
        if (isPosix(backupDir)) {
            assertEquals(
                    PosixFilePermissions.fromString("rwx------"),
                    Files.getPosixFilePermissions(backupDir, LinkOption.NOFOLLOW_LINKS));
        }

        byte[] payload = "encrypted-database-payload".getBytes(StandardCharsets.UTF_8);
        manager.backup(payload);

        List<Path> backups = listFiles(backupDir);
        assertEquals(1, backups.size());
        Path snapshot = backups.get(0);
        assertTrue(snapshot.getFileName().toString().matches(BACKUP_FILENAME_PATTERN));
        assertArrayEquals(payload, Files.readAllBytes(snapshot));
    }

    @Test
    void rollingRetentionKeepsOnlyMostRecentBackups() throws Exception {
        Path backupDir = tempDir.resolve("rolling-backups");
        Path secretKey = tempDir.resolve("keys").resolve("master.key");
        DatabaseBackupManager manager = DatabaseBackupManager.create(backupDir, secretKey, 3);

        for (int i = 1; i <= 5; i++) {
            manager.backup(("backup-" + i).getBytes(StandardCharsets.UTF_8));
        }

        List<Path> backups = listFiles(backupDir);
        assertEquals(3, backups.size());
        for (int i = 0; i < 3; i++) {
            Path snapshot = backups.get(i);
            assertTrue(snapshot.getFileName().toString().matches(BACKUP_FILENAME_PATTERN));
            assertArrayEquals(("backup-" + (i + 3)).getBytes(StandardCharsets.UTF_8), Files.readAllBytes(snapshot));
        }
    }

    @Test
    void appendOnlyModeRetainsAllBackups() throws Exception {
        Path backupDir = tempDir.resolve("append-only-backups");
        Path secretKey = tempDir.resolve("keys").resolve("master.key");
        DatabaseBackupManager manager = DatabaseBackupManager.create(backupDir, secretKey, 0);

        for (int i = 1; i <= 5; i++) {
            manager.backup(("backup-" + i).getBytes(StandardCharsets.UTF_8));
        }

        List<Path> backups = listFiles(backupDir);
        assertEquals(5, backups.size());
        for (int i = 0; i < 5; i++) {
            Path snapshot = backups.get(i);
            assertTrue(snapshot.getFileName().toString().matches(BACKUP_FILENAME_PATTERN));
            assertArrayEquals(("backup-" + (i + 1)).getBytes(StandardCharsets.UTF_8), Files.readAllBytes(snapshot));
        }
    }

    @Test
    void rejectsBackupDirectorySameAsMasterKeyParentDirectory() {
        Path keyDir = tempDir.resolve("keys");
        Path secretKey = keyDir.resolve("master.key");

        assertThrows(IllegalStateException.class, () -> DatabaseBackupManager.create(keyDir, secretKey, 3));
        assertThrows(
                IllegalStateException.class,
                () -> DatabaseBackupManager.create(
                        keyDir.resolve(".").resolve("..").resolve("keys"), secretKey, 3));
        assertTrue(Files.notExists(keyDir));
    }

    @Test
    void rejectsNegativeRetention() {
        Path backupDir = tempDir.resolve("negative-retention");
        Path secretKey = tempDir.resolve("keys").resolve("master.key");

        assertThrows(IllegalStateException.class, () -> DatabaseBackupManager.create(backupDir, secretKey, -1));
        assertTrue(Files.notExists(backupDir));
    }

    @Test
    void rejectsRegularFileAsBackupPathOnCreationAndDuringBackup() throws Exception {
        Path regularFile = Files.createFile(tempDir.resolve("not-a-directory"));
        Path secretKey = tempDir.resolve("keys").resolve("master.key");

        assertThrows(IllegalStateException.class, () -> DatabaseBackupManager.create(regularFile, secretKey, 3));

        Path backupDir = tempDir.resolve("replaced-by-file");
        DatabaseBackupManager manager = DatabaseBackupManager.create(backupDir, secretKey, 3);
        Files.delete(backupDir);
        Files.createFile(backupDir);

        assertThrows(IOException.class, () -> manager.backup("payload".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void rejectsSymlinkBackupDirectoryOnCreationAndDuringBackup() throws Exception {
        assumeTrue(isPosix(tempDir));

        Path secretKey = tempDir.resolve("keys").resolve("master.key");
        Path targetDir = Files.createDirectory(
                tempDir.resolve("target-dir"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Path symlinkOnCreate = tempDir.resolve("symlink-on-create");
        try {
            Files.createSymbolicLink(symlinkOnCreate, targetDir);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            assumeTrue(false, "Symbolic links cannot be created on this platform");
        }

        assertThrows(IllegalStateException.class, () -> DatabaseBackupManager.create(symlinkOnCreate, secretKey, 3));

        Path backupDir = tempDir.resolve("symlink-during-backup");
        DatabaseBackupManager manager = DatabaseBackupManager.create(backupDir, secretKey, 3);
        Files.delete(backupDir);
        Files.createSymbolicLink(backupDir, targetDir);

        assertThrows(IOException.class, () -> manager.backup("payload".getBytes(StandardCharsets.UTF_8)));
        assertTrue(listFiles(targetDir).isEmpty());
    }

    @Test
    void rejectsOpenPosixPermissionsOnCreationAndDuringBackup() throws Exception {
        assumeTrue(isPosix(tempDir));

        Path secretKey = tempDir.resolve("keys").resolve("master.key");
        Path openDir = Files.createDirectory(tempDir.resolve("open-permissions-on-create"));
        Files.setPosixFilePermissions(openDir, PosixFilePermissions.fromString("rwxr-xr-x"));

        assertThrows(IllegalStateException.class, () -> DatabaseBackupManager.create(openDir, secretKey, 3));

        Path backupDir = tempDir.resolve("open-permissions-during-backup");
        DatabaseBackupManager manager = DatabaseBackupManager.create(backupDir, secretKey, 3);
        Files.setPosixFilePermissions(backupDir, PosixFilePermissions.fromString("rwxr-xr-x"));

        assertThrows(IOException.class, () -> manager.backup("payload".getBytes(StandardCharsets.UTF_8)));
        assertTrue(listFiles(backupDir).isEmpty());
    }

    @Test
    void keyValueStoreCreateGeneratesBackupSnapshot() throws Exception {
        Path secret = tempDir.resolve("keys").resolve("master.key");
        MasterKeyTestSupport.provision(secret);
        Path dataDir = Files.createDirectory(tempDir.resolve("data"));
        Path database = dataDir.resolve("canis.db");
        Path backupDir = tempDir.resolve("backups");
        DatabaseBackupManager backupManager = DatabaseBackupManager.create(backupDir, secret, 5);

        KeyValueStore.initialize(database.toString(), secret.toString());
        KeyValueStore store = new KeyValueStore(database.toString(), secret.toString(), backupManager);
        assertTrue(listFiles(backupDir).isEmpty());

        assertTrue(store.create("serviceA"));

        List<Path> backups = listFiles(backupDir);
        assertEquals(1, backups.size());
        Path snapshot = backups.get(0);
        assertTrue(snapshot.getFileName().toString().matches(BACKUP_FILENAME_PATTERN));
        assertArrayEquals(Files.readAllBytes(database), Files.readAllBytes(snapshot));
    }

    private static boolean isPosix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private static List<Path> listFiles(Path dir) throws IOException {
        try (var stream = Files.list(dir)) {
            return stream.sorted(Comparator.comparing(p -> p.getFileName().toString()))
                    .toList();
        }
    }
}
