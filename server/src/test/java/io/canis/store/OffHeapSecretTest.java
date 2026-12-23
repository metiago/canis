package io.canis.store;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class OffHeapSecretTest {

    @Test
    void constructorCopiesBytesOffHeapAndZeroesInputArray() throws Exception {
        byte[] original = "off-heap-rsa-private-key-material".getBytes(StandardCharsets.UTF_8);
        byte[] input = original.clone();

        try (OffHeapSecret secret = new OffHeapSecret(input)) {
            assertArrayEquals(new byte[original.length], input, "Constructor must zero the caller-provided byte array");

            MemorySegment segment = inspectSegment(secret);
            assertTrue(segment.isNative(), "Secret must be stored in native off-heap memory");
            assertTrue(segment.heapBase().isEmpty(), "Native off-heap segment must not be backed by a heap array");
            assertEquals(original.length, segment.byteSize());
            assertArrayEquals(original, segment.toArray(ValueLayout.JAVA_BYTE));

            byte[] copied = secret.copyToHeap();
            try {
                assertArrayEquals(original, copied);
            } finally {
                Arrays.fill(copied, (byte) 0);
            }
        }
    }

    @Test
    void constructorRejectsNullInput() {
        assertThrows(NullPointerException.class, () -> new OffHeapSecret(null));
    }

    @Test
    void constructorHandlesEmptySecretArray() {
        byte[] empty = new byte[0];
        try (OffHeapSecret secret = new OffHeapSecret(empty)) {
            assertArrayEquals(new byte[0], secret.copyToHeap());
            assertArrayEquals(new byte[0], secret.encodeBase64Bytes());
        }
    }

    @Test
    void copyToHeapReturnsIndependentCopyWithoutMutatingOffHeapState() {
        byte[] original = "sensitive-pkcs8-key-bytes".getBytes(StandardCharsets.UTF_8);
        try (OffHeapSecret secret = new OffHeapSecret(original.clone())) {
            byte[] first = secret.copyToHeap();
            assertArrayEquals(original, first);

            Arrays.fill(first, (byte) 0x5A);
            first[0] = (byte) 0xFF;

            byte[] second = secret.copyToHeap();
            try {
                assertNotSame(first, second);
                assertArrayEquals(original, second, "Mutating a heap copy must not alter off-heap secret bytes");
            } finally {
                Arrays.fill(second, (byte) 0);
            }
        }
    }

    @Test
    void encodeBase64BytesReturnsValidUtf8Base64MatchingStandardEncoder() {
        byte[] original = new byte[257];
        for (int i = 0; i < original.length; i++) {
            original[i] = (byte) i;
        }
        byte[] expectedBase64 = Base64.getEncoder().encode(original);

        try (OffHeapSecret secret = new OffHeapSecret(original.clone())) {
            byte[] encoded = secret.encodeBase64Bytes();
            assertArrayEquals(expectedBase64, encoded);
            assertEquals(
                    new String(expectedBase64, StandardCharsets.UTF_8), new String(encoded, StandardCharsets.UTF_8));
            assertArrayEquals(original, Base64.getDecoder().decode(encoded));

            Arrays.fill(encoded, (byte) 0);

            byte[] encodedAgain = secret.encodeBase64Bytes();
            try {
                assertArrayEquals(expectedBase64, encodedAgain);
            } finally {
                Arrays.fill(encodedAgain, (byte) 0);
            }
            byte[] rawAgain = secret.copyToHeap();
            try {
                assertArrayEquals(original, rawAgain);
            } finally {
                Arrays.fill(rawAgain, (byte) 0);
            }
        }
    }

    @Test
    void closeIsIdempotentZeroesNativeSegmentBeforeArenaReleaseAndRejectsFurtherReads() throws Exception {
        byte[] original = "destroy-and-zeroize-secret-material".getBytes(StandardCharsets.UTF_8);
        OffHeapSecret secret = new OffHeapSecret(original.clone());

        MemorySegment segment = inspectSegment(secret);
        Arena originalArena = inspectArena(secret);
        assertTrue(segment.scope().isAlive());
        assertTrue(originalArena.scope().isAlive());
        assertArrayEquals(original, segment.toArray(ValueLayout.JAVA_BYTE));

        AtomicReference<byte[]> bytesObservedAtArenaClose = new AtomicReference<>();
        AtomicInteger arenaCloseCalls = new AtomicInteger();
        Arena observingArena = new Arena() {
            @Override
            public MemorySegment allocate(long byteSize, long byteAlignment) {
                return originalArena.allocate(byteSize, byteAlignment);
            }

            @Override
            public MemorySegment.Scope scope() {
                return originalArena.scope();
            }

            @Override
            public void close() {
                arenaCloseCalls.incrementAndGet();
                bytesObservedAtArenaClose.set(segment.toArray(ValueLayout.JAVA_BYTE));
                originalArena.close();
            }
        };
        replaceArena(secret, observingArena);

        secret.close();
        secret.close();
        secret.close();

        assertEquals(1, arenaCloseCalls.get(), "Repeated close() calls must be idempotent");
        assertArrayEquals(
                new byte[original.length],
                bytesObservedAtArenaClose.get(),
                "Native MemorySegment must be zeroed before releasing the Arena");
        assertFalse(segment.scope().isAlive(), "Native MemorySegment scope must be closed after close()");
        assertFalse(originalArena.scope().isAlive(), "Underlying Arena must be closed after close()");

        assertThrows(IllegalStateException.class, secret::copyToHeap);
        assertThrows(IllegalStateException.class, secret::encodeBase64Bytes);
    }

    @Test
    void concurrentReadsAndCloseNeverExposeCorruptedBytes() throws Exception {
        byte[] original = "concurrent-off-heap-secret-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] expectedBase64 = Base64.getEncoder().encode(original);
        OffHeapSecret secret = new OffHeapSecret(original.clone());

        int readerThreads = 4;
        CountDownLatch startGate = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(readerThreads + 1);
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < readerThreads; t++) {
                futures.add(executor.submit(() -> {
                    startGate.await();
                    for (int i = 0; i < 200; i++) {
                        try {
                            byte[] copy = secret.copyToHeap();
                            try {
                                assertArrayEquals(original, copy);
                            } finally {
                                Arrays.fill(copy, (byte) 0);
                            }
                            byte[] encoded = secret.encodeBase64Bytes();
                            try {
                                assertArrayEquals(expectedBase64, encoded);
                            } finally {
                                Arrays.fill(encoded, (byte) 0);
                            }
                        } catch (IllegalStateException expectedAfterClose) {
                            break;
                        }
                    }
                    return null;
                }));
            }
            futures.add(executor.submit(() -> {
                startGate.await();
                Thread.yield();
                secret.close();
                return null;
            }));

            startGate.countDown();
            for (Future<?> future : futures) {
                future.get();
            }
        } finally {
            secret.close();
            executor.shutdownNow();
        }

        assertThrows(IllegalStateException.class, secret::copyToHeap);
        assertThrows(IllegalStateException.class, secret::encodeBase64Bytes);
    }

    static MemorySegment inspectSegment(OffHeapSecret secret) throws Exception {
        Field field = OffHeapSecret.class.getDeclaredField("segment");
        field.setAccessible(true);
        return (MemorySegment) field.get(secret);
    }

    private static Arena inspectArena(OffHeapSecret secret) throws Exception {
        Field field = OffHeapSecret.class.getDeclaredField("arena");
        field.setAccessible(true);
        return (Arena) field.get(secret);
    }

    private static void replaceArena(OffHeapSecret secret, Arena replacement) throws Exception {
        Field field = OffHeapSecret.class.getDeclaredField("arena");
        field.setAccessible(true);
        field.set(secret, replacement);
    }
}
