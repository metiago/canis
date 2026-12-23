package io.canis.store;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;

final class OffHeapSecret implements AutoCloseable {

    private final Arena arena = Arena.ofShared();
    private final MemorySegment segment;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private boolean closed = false;

    OffHeapSecret(byte[] raw) {
        Objects.requireNonNull(raw, "Secret bytes cannot be null");
        try {
            this.segment = arena.allocate(raw.length);
            MemorySegment.copy(raw, 0, segment, ValueLayout.JAVA_BYTE, 0, raw.length);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    /** Copies raw bytes into a short-lived heap array. Caller MUST zero the returned array. */
    byte[] copyToHeap() {
        lock.readLock().lock();
        try {

            if (closed) {
                throw new IllegalStateException("Secret has been destroyed");
            }
            byte[] copy = new byte[(int) segment.byteSize()];
            MemorySegment.copy(segment, ValueLayout.JAVA_BYTE, 0, copy, 0, copy.length);
            return copy;

        } finally {
            lock.readLock().unlock();
        }
    }

    /** Returns Base64-encoded bytes (UTF-8) for serialization. Caller MUST zero the returned array. */
    byte[] encodeBase64Bytes() {
        byte[] raw = copyToHeap();
        try {
            return Base64.getEncoder().encode(raw);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            if (!closed) {
                closed = true;
                segment.fill((byte) 0);
                arena.close();
            }
        } finally {
            lock.writeLock().unlock();
        }
    }
}
