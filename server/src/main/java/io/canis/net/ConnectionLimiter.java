package io.canis.net;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class ConnectionLimiter {

    private static final Logger logger = LoggerFactory.getLogger(ConnectionLimiter.class);
    private static final long OVERLOAD_LOG_INTERVAL_NANOS =
            Duration.ofSeconds(5).toNanos();

    private final int maxConnections;
    private final int queueTimeoutMs;
    private final Semaphore permits;
    private final AtomicLong activeConnections = new AtomicLong();
    private final AtomicLong rejectedConnections = new AtomicLong();
    private final AtomicLong lastOverloadLogNanos = new AtomicLong();

    public ConnectionLimiter(int maxConnections, int queueTimeoutMs) {
        if (maxConnections <= 0) {
            throw new IllegalArgumentException("maxConnections must be positive");
        }
        if (queueTimeoutMs < 0) {
            throw new IllegalArgumentException("queueTimeoutMs must be non-negative");
        }
        this.maxConnections = maxConnections;
        this.queueTimeoutMs = queueTimeoutMs;
        this.permits = new Semaphore(maxConnections, true);
    }

    public Optional<Permit> tryAcquire() {
        boolean acquired;
        try {
            acquired = permits.tryAcquire(queueTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }

        if (!acquired) {
            long totalRejected = rejectedConnections.incrementAndGet();
            logOverloadThrottled(totalRejected);
            return Optional.empty();
        }

        activeConnections.incrementAndGet();
        return Optional.of(new Permit());
    }

    public int maxConnections() {
        return maxConnections;
    }

    public int queueTimeoutMs() {
        return queueTimeoutMs;
    }

    public long activeConnections() {
        return activeConnections.get();
    }

    public long rejectedConnections() {
        return rejectedConnections.get();
    }

    private void logOverloadThrottled(long totalRejected) {
        long now = System.nanoTime();
        long last = lastOverloadLogNanos.get();
        if ((now - last) >= OVERLOAD_LOG_INTERVAL_NANOS && lastOverloadLogNanos.compareAndSet(last, now)) {
            logger.warn(
                    "Connection limit reached (maxConnections={}); rejecting excess connections (totalRejected={})",
                    maxConnections,
                    totalRejected);
        }
    }

    public final class Permit implements AutoCloseable {
        private final AtomicBoolean released = new AtomicBoolean(false);

        private Permit() {}

        @Override
        public void close() {
            if (released.compareAndSet(false, true)) {
                activeConnections.decrementAndGet();
                permits.release();
            }
        }
    }
}
