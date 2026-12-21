package io.canis.net;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class ConnectionLimiterTest {

    @Test
    void allowsConnectionsUpToLimitAndRejectsExcessAfterQueueTimeout() {
        var limiter = new ConnectionLimiter(3, 50);
        var permits = new ArrayList<ConnectionLimiter.Permit>();

        for (int i = 0; i < 3; i++) {
            Optional<ConnectionLimiter.Permit> permit = limiter.tryAcquire();
            assertTrue(permit.isPresent(), "Should acquire permit " + (i + 1));
            permits.add(permit.get());
        }

        assertEquals(3, limiter.activeConnections());
        assertEquals(0, limiter.rejectedConnections());

        // 4th connection must fail after ~50ms queue timeout
        long startNanos = System.nanoTime();
        Optional<ConnectionLimiter.Permit> rejected = limiter.tryAcquire();
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);

        assertTrue(rejected.isEmpty());
        assertEquals(1, limiter.rejectedConnections());
        assertTrue(elapsedMs >= 40, "Expected wait close to queueTimeoutMs, got " + elapsedMs + "ms");

        // Release one permit and verify recovery
        permits.removeFirst().close();
        assertEquals(2, limiter.activeConnections());

        Optional<ConnectionLimiter.Permit> recovered = limiter.tryAcquire();
        assertTrue(recovered.isPresent());
        assertEquals(3, limiter.activeConnections());

        // Cleanup remaining permits
        recovered.get().close();
        permits.forEach(ConnectionLimiter.Permit::close);
        assertEquals(0, limiter.activeConnections());
    }

    @Test
    void permitCloseIsIdempotentAndDoesNotLeakOrOverRelease() {
        var limiter = new ConnectionLimiter(1, 10);

        var permit = limiter.tryAcquire().orElseThrow();
        assertEquals(1, limiter.activeConnections());

        // Closing multiple times must only release once
        permit.close();
        permit.close();
        assertEquals(0, limiter.activeConnections());

        // Capacity must still be strictly 1 (not inflated to 2)
        var first = limiter.tryAcquire();
        var second = limiter.tryAcquire();
        assertTrue(first.isPresent());
        assertTrue(second.isEmpty());

        first.get().close();
    }

    @Test
    void admitsQueuedConnectionWhenPermitIsReleasedBeforeTimeout() throws Exception {
        var limiter = new ConnectionLimiter(1, 500);
        var held = limiter.tryAcquire().orElseThrow();
        var readyToRelease = new CountDownLatch(1);

        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            executor.submit(() -> {
                readyToRelease.await(1, TimeUnit.SECONDS);
                Thread.sleep(50);
                held.close();
                return null;
            });

            readyToRelease.countDown();
            Optional<ConnectionLimiter.Permit> queued =
                    assertTimeoutPreemptively(Duration.ofMillis(400), limiter::tryAcquire);
            assertTrue(queued.isPresent());
            queued.get().close();
        }

        assertEquals(0, limiter.activeConnections());
        assertEquals(0, limiter.rejectedConnections());
    }
}
