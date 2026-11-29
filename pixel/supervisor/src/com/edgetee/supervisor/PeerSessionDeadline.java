package com.edgetee.supervisor;

/** Process-local expiry that wall-clock rollback cannot extend. */
public final class PeerSessionDeadline {
    private static final long MAX_ACCEPTED_MILLIS = 120_000L;
    private final long monotonicExpiry;

    private PeerSessionDeadline(long monotonicExpiry) {
        this.monotonicExpiry = monotonicExpiry;
    }

    public static PeerSessionDeadline accepted(long nowMonotonicMillis,
            long nowWallSeconds, long transcriptExpirySeconds) {
        if (nowMonotonicMillis < 0 || nowWallSeconds < 0
                || transcriptExpirySeconds <= nowWallSeconds)
            throw new SecurityException("accepted transcript already expired");
        long remainingSeconds = transcriptExpirySeconds - nowWallSeconds;
        long millis = remainingSeconds >= 120 ? MAX_ACCEPTED_MILLIS
                : remainingSeconds * 1000L;
        if (nowMonotonicMillis > Long.MAX_VALUE - millis)
            throw new SecurityException("invalid monotonic deadline");
        return new PeerSessionDeadline(nowMonotonicMillis + millis);
    }

    public void requireFresh(long nowMonotonicMillis) {
        if (nowMonotonicMillis < 0 || nowMonotonicMillis >= monotonicExpiry)
            throw new SecurityException("accepted session expired on monotonic clock");
    }
}
