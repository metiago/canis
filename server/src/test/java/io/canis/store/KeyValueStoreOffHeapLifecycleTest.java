package io.canis.store;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.canis.MasterKeyTestSupport;
import io.canis.crypto.Cryptographer;
import java.lang.foreign.MemorySegment;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KeyValueStoreOffHeapLifecycleTest {

    @TempDir
    Path tempDir;

    @Test
    void crudAndDecryptPersistAcrossStoreReloadsWithOffHeapSecrets() throws Exception {
        Path database = tempDir.resolve("lifecycle.db");
        Path masterKey = tempDir.resolve("lifecycle.key");
        MasterKeyTestSupport.provision(masterKey);
        KeyValueStore.initialize(database.toString(), masterKey.toString());

        byte[] plaintextA = "envelope-key-for-service-a".getBytes(StandardCharsets.UTF_8);
        byte[] plaintextB = "envelope-key-for-service-b".getBytes(StandardCharsets.UTF_8);
        Entry entryA;
        Entry entryB;
        byte[] ciphertextA;
        byte[] ciphertextB;

        try (KeyValueStore store = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertTrue(store.create("serviceA"));
            assertTrue(store.create("serviceB"));

            OffHeapSecret secretA = inspectSecret(store, "serviceA");
            OffHeapSecret secretB = inspectSecret(store, "serviceB");
            assertLiveNativeSecret(secretA);
            assertLiveNativeSecret(secretB);

            // Duplicate create must not replace existing key material or OffHeapSecret
            assertFalse(store.create("serviceA"));
            assertSame(secretA, inspectSecret(store, "serviceA"));

            entryA = store.get("serviceA");
            entryB = store.get("serviceB");
            assertNotNull(entryA);
            assertNotNull(entryB);
            assertEquals("serviceA", entryA.name());
            assertEquals("serviceB", entryB.name());

            List<Entry> entries = store.list();
            assertEquals(2, entries.size());
            assertTrue(entries.contains(entryA));
            assertTrue(entries.contains(entryB));

            ciphertextA = Cryptographer.encrypt(plaintextA, decodePublicKey(entryA.publicKey()));
            ciphertextB = Cryptographer.encrypt(plaintextB, decodePublicKey(entryB.publicKey()));
            assertArrayEquals(plaintextA, store.decrypt("serviceA", ciphertextA));
            assertArrayEquals(plaintextB, store.decrypt("serviceB", ciphertextB));
        }

        try (KeyValueStore reloaded = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertTrue(reloaded.isHealthy());
            assertEquals(entryA, reloaded.get("serviceA"));
            assertEquals(entryB, reloaded.get("serviceB"));
            assertEquals(2, reloaded.list().size());
            assertLiveNativeSecret(inspectSecret(reloaded, "serviceA"));
            assertLiveNativeSecret(inspectSecret(reloaded, "serviceB"));

            assertArrayEquals(plaintextA, reloaded.decrypt("serviceA", ciphertextA));
            assertArrayEquals(plaintextB, reloaded.decrypt("serviceB", ciphertextB));

            reloaded.delete("serviceA");
            assertNull(reloaded.get("serviceA"));
            assertEquals(1, reloaded.list().size());
            assertThrows(NoSuchElementException.class, () -> reloaded.decrypt("serviceA", ciphertextA));
            assertArrayEquals(plaintextB, reloaded.decrypt("serviceB", ciphertextB));
        }

        try (KeyValueStore afterDelete = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertNull(afterDelete.get("serviceA"));
            assertEquals(entryB, afterDelete.get("serviceB"));
            assertEquals(1, afterDelete.list().size());
            assertArrayEquals(plaintextB, afterDelete.decrypt("serviceB", ciphertextB));
        }
    }

    @Test
    void deleteRemovesKeyPersistsChangeAndDestroysOffHeapSecret() throws Exception {
        Path database = tempDir.resolve("delete.db");
        Path masterKey = tempDir.resolve("delete.key");
        MasterKeyTestSupport.provision(masterKey);
        KeyValueStore.initialize(database.toString(), masterKey.toString());

        byte[] plaintextB = "service-b-still-active".getBytes(StandardCharsets.UTF_8);
        byte[] ciphertextB;

        try (KeyValueStore store = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertTrue(store.create("serviceA"));
            assertTrue(store.create("serviceB"));

            OffHeapSecret secretA = inspectSecret(store, "serviceA");
            OffHeapSecret secretB = inspectSecret(store, "serviceB");
            MemorySegment segmentA = OffHeapSecretTest.inspectSegment(secretA);
            assertLiveNativeSecret(secretA);
            assertLiveNativeSecret(secretB);

            Entry entryA = store.get("serviceA");
            Entry entryB = store.get("serviceB");
            byte[] ciphertextA = Cryptographer.encrypt(
                    "service-a-before-delete".getBytes(StandardCharsets.UTF_8), decodePublicKey(entryA.publicKey()));
            ciphertextB = Cryptographer.encrypt(plaintextB, decodePublicKey(entryB.publicKey()));

            store.delete("serviceA");

            assertNull(store.get("serviceA"));
            assertNull(inspectSecret(store, "serviceA"));
            assertThrows(NoSuchElementException.class, () -> store.decrypt("serviceA", ciphertextA));

            assertFalse(segmentA.scope().isAlive(), "Deleted key's native MemorySegment must be released");
            assertThrows(IllegalStateException.class, secretA::copyToHeap);
            assertThrows(IllegalStateException.class, secretA::encodeBase64Bytes);

            // Deleting an absent key must be a safe no-op and leave remaining keys intact
            store.delete("nonexistent");
            assertLiveNativeSecret(secretB);
            assertArrayEquals(plaintextB, store.decrypt("serviceB", ciphertextB));
        }

        try (KeyValueStore reloaded = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertNull(reloaded.get("serviceA"));
            assertNotNull(reloaded.get("serviceB"));
            assertArrayEquals(plaintextB, reloaded.decrypt("serviceB", ciphertextB));
        }
    }

    @Test
    void deleteRollbackOnSaveFailureDoesNotDestroyOffHeapSecret() throws Exception {
        Path database = tempDir.resolve("delete-rollback.db");
        Path masterKey = tempDir.resolve("delete-rollback.key");
        MasterKeyTestSupport.provision(masterKey);
        KeyValueStore.initialize(database.toString(), masterKey.toString());

        try (KeyValueStore store = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertTrue(store.create("serviceA"));
            OffHeapSecret secretA = inspectSecret(store, "serviceA");
            assertLiveNativeSecret(secretA);

            Files.delete(database);

            assertThrows(IllegalStateException.class, () -> store.delete("serviceA"));
            assertFalse(store.isHealthy());
            assertSame(secretA, inspectSecret(store, "serviceA"), "Failed delete must roll back the entry in store");
            assertLiveNativeSecret(secretA);
        }
    }

    @Test
    void createFailureDoesNotRetainKeyInStore() throws Exception {
        Path database = tempDir.resolve("create-rollback.db");
        Path masterKey = tempDir.resolve("create-rollback.key");
        MasterKeyTestSupport.provision(masterKey);
        KeyValueStore.initialize(database.toString(), masterKey.toString());

        try (KeyValueStore store = new KeyValueStore(database.toString(), masterKey.toString())) {
            assertTrue(store.create("serviceA"));
            Files.delete(database);

            assertThrows(IllegalStateException.class, () -> store.create("serviceB"));
            assertFalse(store.isHealthy());
            assertNull(inspectSecret(store, "serviceB"));
            assertNotNull(inspectSecret(store, "serviceA"));
        }
    }

    @Test
    void closeMarksUnhealthyDestroysAllSecretsAndRejectsSubsequentOperations() throws Exception {
        Path database = tempDir.resolve("close.db");
        Path masterKey = tempDir.resolve("close.key");
        MasterKeyTestSupport.provision(masterKey);
        KeyValueStore.initialize(database.toString(), masterKey.toString());

        KeyValueStore store = new KeyValueStore(database.toString(), masterKey.toString());
        assertTrue(store.create("serviceA"));
        assertTrue(store.create("serviceB"));

        OffHeapSecret secretA = inspectSecret(store, "serviceA");
        OffHeapSecret secretB = inspectSecret(store, "serviceB");
        MemorySegment segmentA = OffHeapSecretTest.inspectSegment(secretA);
        MemorySegment segmentB = OffHeapSecretTest.inspectSegment(secretB);
        assertLiveNativeSecret(secretA);
        assertLiveNativeSecret(secretB);

        byte[] ciphertextA = Cryptographer.encrypt(
                "payload-before-close".getBytes(StandardCharsets.UTF_8),
                decodePublicKey(store.get("serviceA").publicKey()));
        assertTrue(store.isHealthy());

        store.close();
        store.close();

        assertFalse(store.isHealthy());
        assertTrue(inspectStoreMap(store).isEmpty(), "close() must clear all entries from the in-memory map");

        assertFalse(segmentA.scope().isAlive());
        assertFalse(segmentB.scope().isAlive());
        assertThrows(IllegalStateException.class, secretA::copyToHeap);
        assertThrows(IllegalStateException.class, secretA::encodeBase64Bytes);
        assertThrows(IllegalStateException.class, secretB::copyToHeap);
        assertThrows(IllegalStateException.class, secretB::encodeBase64Bytes);

        assertThrows(IllegalStateException.class, () -> store.get("serviceA"));
        assertThrows(IllegalStateException.class, () -> store.create("serviceC"));
        assertThrows(IllegalStateException.class, () -> store.decrypt("serviceA", ciphertextA));
        assertThrows(IllegalStateException.class, () -> store.delete("serviceA"));
        assertThrows(IllegalStateException.class, store::list);
        assertThrows(IllegalStateException.class, store::ensureHealthy);
    }

    @Test
    void tryWithResourcesClosesStoreAndDestroysSecrets() throws Exception {
        Path database = tempDir.resolve("autoclose.db");
        Path masterKey = tempDir.resolve("autoclose.key");
        MasterKeyTestSupport.provision(masterKey);
        KeyValueStore.initialize(database.toString(), masterKey.toString());

        KeyValueStore escapedRef;
        OffHeapSecret secret;
        try (KeyValueStore store = new KeyValueStore(database.toString(), masterKey.toString())) {
            escapedRef = store;
            assertTrue(store.create("serviceA"));
            secret = inspectSecret(store, "serviceA");
            assertLiveNativeSecret(secret);
        }

        assertFalse(escapedRef.isHealthy());
        assertThrows(IllegalStateException.class, secret::copyToHeap);
        assertThrows(IllegalStateException.class, () -> escapedRef.get("serviceA"));
    }

    private static void assertLiveNativeSecret(OffHeapSecret secret) throws Exception {
        assertNotNull(secret);
        MemorySegment segment = OffHeapSecretTest.inspectSegment(secret);
        assertTrue(segment.isNative());
        assertTrue(segment.scope().isAlive());
        byte[] copy = secret.copyToHeap();
        try {
            assertTrue(copy.length > 0);
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
    }

    private static PublicKey decodePublicKey(String base64PublicKey) throws Exception {
        byte[] encoded = Base64.getDecoder().decode(base64PublicKey);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> inspectStoreMap(KeyValueStore store) throws Exception {
        Field field = KeyValueStore.class.getDeclaredField("store");
        field.setAccessible(true);
        return (Map<String, Object>) field.get(store);
    }

    private static OffHeapSecret inspectSecret(KeyValueStore store, String key) throws Exception {
        Object storedKey = inspectStoreMap(store).get(key);
        if (storedKey == null) {
            return null;
        }
        Method accessor = storedKey.getClass().getDeclaredMethod("privateKey");
        accessor.setAccessible(true);
        return (OffHeapSecret) accessor.invoke(storedKey);
    }
}
