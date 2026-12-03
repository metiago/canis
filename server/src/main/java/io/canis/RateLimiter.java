package io.canis;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class RateLimiter {

    private record RateLimitEntry(int count, long windowStartNanos) {}

    private static final int MAX_REQUESTS = 5;
    private static final long WINDOW_NANOS = Duration.ofSeconds(1).toNanos();
    private static final ConcurrentHashMap<String, RateLimitEntry> LIMITS = new ConcurrentHashMap<>();

    static {
        try (ScheduledExecutorService cleaner = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "rate-limit-cleaner");
            t.setDaemon(true); // Crucial so it doesn't block JVM shutdown
            return t;
        })) {
            cleaner.scheduleAtFixedRate(RateLimiter::cleanup, 1, 1, TimeUnit.MINUTES);
        }
    }

    private RateLimiter() {} // Prevent instantiation

    public static boolean allowRequest(String ip) {
        long now = System.nanoTime();
        RateLimitEntry updated = LIMITS.compute(ip, (k, existing) -> {
            if (existing == null || (now - existing.windowStartNanos()) >= WINDOW_NANOS) {
                return new RateLimitEntry(1, now);
            }
            return new RateLimitEntry(existing.count() + 1, existing.windowStartNanos());
        });
        return updated.count() <= MAX_REQUESTS;
    }

    private static void cleanup() {
        long now = System.nanoTime();
        LIMITS.entrySet().removeIf(e -> (now - e.getValue().windowStartNanos()) >= WINDOW_NANOS);
    }
}
