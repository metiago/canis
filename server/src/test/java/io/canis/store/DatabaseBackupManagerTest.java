package io.canis.store;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.canis.MasterKeyTestSupport;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryStream;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.StandardOpenOption;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
        if (isPosix(backupDir)) {
            assertEquals(
                    PosixFilePermissions.fromString("rw-------"),
                    Files.getPosixFilePermissions(snapshot, LinkOption.NOFOLLOW_LINKS));
        }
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
    void appendOnlyModeWritesDirectlyWithoutRenameOrDelete() throws Exception {
        Path realBackupDir = tempDir.resolve("append-only-strict");
        Path secretKey = tempDir.resolve("keys").resolve("master.key");
        AppendOnlyFileSystemProvider provider =
                new AppendOnlyFileSystemProvider(tempDir.getFileSystem().provider(), false);
        Path wrappedBackupDir = provider.wrap(realBackupDir);

        DatabaseBackupManager manager = DatabaseBackupManager.create(wrappedBackupDir, secretKey, 0);

        for (int i = 1; i <= 5; i++) {
            manager.backup(("append-only-" + i).getBytes(StandardCharsets.UTF_8));
        }

        assertEquals(0, provider.moveCalls);
        assertEquals(0, provider.deleteCalls);
        assertEquals(0, provider.byteChannelCalls);
        assertEquals(5, provider.openedChannels.size());
        for (OpenedChannel opened : provider.openedChannels) {
            assertTrue(opened.fileName().matches(BACKUP_FILENAME_PATTERN));
            assertTrue(opened.options().contains(StandardOpenOption.CREATE_NEW));
            assertTrue(opened.options().contains(StandardOpenOption.WRITE));
        }

        List<Path> backups = listFiles(realBackupDir);
        assertEquals(5, backups.size());
        for (int i = 0; i < 5; i++) {
            Path snapshot = backups.get(i);
            assertTrue(snapshot.getFileName().toString().matches(BACKUP_FILENAME_PATTERN));
            assertArrayEquals(
                    ("append-only-" + (i + 1)).getBytes(StandardCharsets.UTF_8), Files.readAllBytes(snapshot));
            if (isPosix(realBackupDir)) {
                assertEquals(
                        PosixFilePermissions.fromString("rw-------"),
                        Files.getPosixFilePermissions(snapshot, LinkOption.NOFOLLOW_LINKS));
            }
        }
    }

    @Test
    void backupIgnoresUnsupportedPosixAttributesOnOpen() throws Exception {
        Path realBackupDir = tempDir.resolve("non-posix-attrs");
        Path secretKey = tempDir.resolve("keys").resolve("master.key");
        AppendOnlyFileSystemProvider provider =
                new AppendOnlyFileSystemProvider(tempDir.getFileSystem().provider(), true);
        Path wrappedBackupDir = provider.wrap(realBackupDir);

        DatabaseBackupManager manager = DatabaseBackupManager.create(wrappedBackupDir, secretKey, 0);
        byte[] payload = "fallback-payload".getBytes(StandardCharsets.UTF_8);
        manager.backup(payload);

        List<Path> backups = listFiles(realBackupDir);
        assertEquals(1, backups.size());
        assertTrue(backups.get(0).getFileName().toString().matches(BACKUP_FILENAME_PATTERN));
        assertArrayEquals(payload, Files.readAllBytes(backups.get(0)));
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

    private record OpenedChannel(String fileName, Set<OpenOption> options) {}

    /**
     * Forwarding FileSystemProvider that simulates a Linux {@code chattr +a} directory by rejecting rename
     * ({@code move}) and deletion operations while recording direct file opens.
     */
    private static final class AppendOnlyFileSystemProvider extends FileSystemProvider {

        private final FileSystemProvider delegate;
        private final boolean rejectPosixFileAttrsOnOpen;
        private final FileSystem fileSystem;
        private final List<OpenedChannel> openedChannels = new ArrayList<>();
        private int moveCalls;
        private int deleteCalls;
        private int byteChannelCalls;

        private AppendOnlyFileSystemProvider(FileSystemProvider delegate, boolean rejectPosixFileAttrsOnOpen) {
            this.delegate = delegate;
            this.rejectPosixFileAttrsOnOpen = rejectPosixFileAttrsOnOpen;
            this.fileSystem = new ForwardingFileSystem(delegate.getFileSystem(URI.create("file:///")), this);
        }

        private Path wrap(Path target) {
            if (target == null) {
                return null;
            }
            if (Proxy.isProxyClass(target.getClass())
                    && Proxy.getInvocationHandler(target) instanceof WrappedPathHandler) {
                return target;
            }
            return (Path) Proxy.newProxyInstance(
                    Path.class.getClassLoader(), new Class<?>[] {Path.class}, new WrappedPathHandler(target));
        }

        private Path unwrap(Path path) {
            if (path != null
                    && Proxy.isProxyClass(path.getClass())
                    && Proxy.getInvocationHandler(path) instanceof WrappedPathHandler handler) {
                return handler.delegate;
            }
            return path;
        }

        private final class WrappedPathHandler implements java.lang.reflect.InvocationHandler {
            private final Path delegate;

            private WrappedPathHandler(Path delegate) {
                this.delegate = delegate;
            }

            @Override
            public Object invoke(Object proxy, java.lang.reflect.Method method, Object[] args) throws Throwable {
                if ("getFileSystem".equals(method.getName()) && (args == null || args.length == 0)) {
                    return fileSystem;
                }
                Object[] unwrappedArgs = null;
                if (args != null) {
                    unwrappedArgs = new Object[args.length];
                    for (int i = 0; i < args.length; i++) {
                        unwrappedArgs[i] = args[i] instanceof Path p ? unwrap(p) : args[i];
                    }
                }
                Object result;
                try {
                    result = method.invoke(delegate, unwrappedArgs);
                } catch (java.lang.reflect.InvocationTargetException e) {
                    throw e.getCause();
                }
                return result instanceof Path p ? wrap(p) : result;
            }
        }

        @Override
        public String getScheme() {
            return delegate.getScheme();
        }

        @Override
        public FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
            return delegate.newFileSystem(uri, env);
        }

        @Override
        public FileSystem getFileSystem(URI uri) {
            return fileSystem;
        }

        @Override
        public Path getPath(URI uri) {
            return wrap(delegate.getPath(uri));
        }

        @Override
        public FileChannel newFileChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs)
                throws IOException {
            if (rejectPosixFileAttrsOnOpen && attrs != null && attrs.length > 0) {
                throw new UnsupportedOperationException("POSIX file attributes not supported");
            }
            Path realPath = unwrap(path);
            openedChannels.add(new OpenedChannel(realPath.getFileName().toString(), Set.copyOf(options)));
            return delegate.newFileChannel(realPath, options, attrs);
        }

        @Override
        public SeekableByteChannel newByteChannel(
                Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
            byteChannelCalls++;
            throw new AccessDeniedException(path.toString(), null, "Unexpected byte channel open in append-only dir");
        }

        @Override
        public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter)
                throws IOException {
            return delegate.newDirectoryStream(unwrap(dir), filter);
        }

        @Override
        public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
            delegate.createDirectory(unwrap(dir), attrs);
        }

        @Override
        public void delete(Path path) throws IOException {
            deleteCalls++;
            throw new AccessDeniedException(path.toString(), null, "Append-only directory forbids delete");
        }

        @Override
        public boolean deleteIfExists(Path path) throws IOException {
            deleteCalls++;
            throw new AccessDeniedException(path.toString(), null, "Append-only directory forbids delete");
        }

        @Override
        public void copy(Path source, Path target, CopyOption... options) throws IOException {
            delegate.copy(unwrap(source), unwrap(target), options);
        }

        @Override
        public void move(Path source, Path target, CopyOption... options) throws IOException {
            moveCalls++;
            throw new AccessDeniedException(
                    source.toString(), target.toString(), "Append-only directory forbids rename");
        }

        @Override
        public boolean isSameFile(Path path, Path path2) throws IOException {
            return delegate.isSameFile(unwrap(path), unwrap(path2));
        }

        @Override
        public boolean isHidden(Path path) throws IOException {
            return delegate.isHidden(unwrap(path));
        }

        @Override
        public FileStore getFileStore(Path path) throws IOException {
            return delegate.getFileStore(unwrap(path));
        }

        @Override
        public void checkAccess(Path path, AccessMode... modes) throws IOException {
            delegate.checkAccess(unwrap(path), modes);
        }

        @Override
        public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
            return delegate.getFileAttributeView(unwrap(path), type, options);
        }

        @Override
        public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options)
                throws IOException {
            return delegate.readAttributes(unwrap(path), type, options);
        }

        @Override
        public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options)
                throws IOException {
            return delegate.readAttributes(unwrap(path), attributes, options);
        }

        @Override
        public void setAttribute(Path path, String attribute, Object value, LinkOption... options) throws IOException {
            delegate.setAttribute(unwrap(path), attribute, value, options);
        }
    }

    private static final class ForwardingFileSystem extends FileSystem {

        private final FileSystem delegate;
        private final AppendOnlyFileSystemProvider provider;

        private ForwardingFileSystem(FileSystem delegate, AppendOnlyFileSystemProvider provider) {
            this.delegate = delegate;
            this.provider = provider;
        }

        @Override
        public FileSystemProvider provider() {
            return provider;
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }

        @Override
        public boolean isOpen() {
            return delegate.isOpen();
        }

        @Override
        public boolean isReadOnly() {
            return delegate.isReadOnly();
        }

        @Override
        public String getSeparator() {
            return delegate.getSeparator();
        }

        @Override
        public Iterable<Path> getRootDirectories() {
            return delegate.getRootDirectories();
        }

        @Override
        public Iterable<FileStore> getFileStores() {
            return delegate.getFileStores();
        }

        @Override
        public Set<String> supportedFileAttributeViews() {
            return delegate.supportedFileAttributeViews();
        }

        @Override
        public Path getPath(String first, String... more) {
            return provider.wrap(delegate.getPath(first, more));
        }

        @Override
        public PathMatcher getPathMatcher(String syntaxAndPattern) {
            return delegate.getPathMatcher(syntaxAndPattern);
        }

        @Override
        public UserPrincipalLookupService getUserPrincipalLookupService() {
            return delegate.getUserPrincipalLookupService();
        }

        @Override
        public WatchService newWatchService() throws IOException {
            return delegate.newWatchService();
        }
    }
}
