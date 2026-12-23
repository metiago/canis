package io.canis.store;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Instant;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class DatabaseBackupManager {

    private static final Logger logger = LoggerFactory.getLogger(DatabaseBackupManager.class);
    private static final int DEFAULT_RETENTION = 20;

    private final Path backupDir;
    private final int maxRetention;
    private final AtomicLong sequence = new AtomicLong(0);

    private DatabaseBackupManager(Path backupDir, int maxRetention) {
        this.backupDir = backupDir;
        this.maxRetention = maxRetention;
    }

    public static DatabaseBackupManager disabled() {
        return new DatabaseBackupManager(null, 0);
    }

    public static DatabaseBackupManager fromEnvironment(Path databasePath, Path secretKeyPath) {
        String envDir = System.getenv("CANIS_BACKUP_DIR");
        if (envDir != null && envDir.trim().equalsIgnoreCase("disabled")) {
            logger.warn("CANIS automatic database backups are disabled");
            return disabled();
        }

        Path dir = Optional.ofNullable(envDir)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(Path::of)
                .orElseGet(() ->
                        databasePath.toAbsolutePath().normalize().getParent().resolve("backups"));

        String envRet = System.getenv("CANIS_BACKUP_RETENTION");
        int retention = (envRet != null && !envRet.isBlank()) ? Integer.parseInt(envRet.trim()) : DEFAULT_RETENTION;

        return create(dir, secretKeyPath, retention);
    }

    public static DatabaseBackupManager create(Path backupDir, Path secretKeyPath, int maxRetention) {
        if (backupDir == null) {
            return disabled();
        }
        if (maxRetention < 0) {
            throw new IllegalStateException("CANIS_BACKUP_RETENTION cannot be negative");
        }

        Path dir = backupDir.toAbsolutePath().normalize();
        if (secretKeyPath != null
                && dir.equals(secretKeyPath.toAbsolutePath().normalize().getParent())) {
            throw new IllegalStateException("Backup directory cannot be the same as master key directory");
        }

        try {
            if (Files.notExists(dir, LinkOption.NOFOLLOW_LINKS)) {
                if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    var perms = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
                    Files.createDirectory(dir, perms);
                } else {
                    Files.createDirectory(dir);
                }
            }
            validateDirectory(dir);
        } catch (IOException | SecurityException e) {
            throw new IllegalStateException("Invalid CANIS backup directory: " + dir, e);
        }

        return new DatabaseBackupManager(dir, maxRetention);
    }

    public void backup(byte[] encryptedData) throws IOException {
        if (backupDir == null) {
            return;
        }
        validateDirectory(backupDir);
        var fileName = "db-%d-%d.dat".formatted(Instant.now().toEpochMilli(), sequence.incrementAndGet());
        var target = backupDir.resolve(fileName);
        try (FileChannel out = openSnapshotChannel(target)) {
            ByteBuffer buf = ByteBuffer.wrap(encryptedData);
            while (buf.hasRemaining()) {
                out.write(buf);
            }
            out.force(true);
        }

        if (maxRetention > 0) {
            pruneOldBackups();
        }
    }

    private static FileChannel openSnapshotChannel(Path target) throws IOException {
        var options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        if (target.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            var perms = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
            try {
                return FileChannel.open(target, options, perms);
            } catch (UnsupportedOperationException _) {
                // Ignore unsupported POSIX attributes on filesystems that do not allow setting them on open.
            }
        }
        return FileChannel.open(target, options);
    }

    private void pruneOldBackups() throws IOException {
        try (var stream = Files.list(backupDir)) {
            var files = stream.filter(p -> p.getFileName().toString().matches("db-\\d+-\\d+\\.dat"))
                    .sorted(Comparator.comparing(p -> p.getFileName().toString()))
                    .toList();

            for (int i = 0; i < files.size() - maxRetention; i++) {
                Files.deleteIfExists(files.get(i));
            }
        }
    }

    private static void validateDirectory(Path dir) throws IOException {

        BasicFileAttributes basic = Files.readAttributes(dir, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isDirectory()) {
            throw new IOException("Backup path is not a regular directory");
        }

        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            PosixFileAttributes posix = Files.readAttributes(dir, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            String user = ProcessHandle.current()
                    .info()
                    .user()
                    .orElseThrow(() -> new IOException("Process identity unavailable"));

            UserPrincipal current =
                    dir.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(user);

            Set<PosixFilePermission> forbidden = EnumSet.of(
                    PosixFilePermission.GROUP_READ,
                    PosixFilePermission.GROUP_WRITE,
                    PosixFilePermission.GROUP_EXECUTE,
                    PosixFilePermission.OTHERS_READ,
                    PosixFilePermission.OTHERS_WRITE,
                    PosixFilePermission.OTHERS_EXECUTE);

            if (!posix.owner().equals(current) || posix.permissions().stream().anyMatch(forbidden::contains)) {
                throw new IOException("Backup directory has unsafe ownership or permissions");
            }
        }
    }
}
