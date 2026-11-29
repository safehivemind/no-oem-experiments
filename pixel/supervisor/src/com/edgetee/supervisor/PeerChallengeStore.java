package com.edgetee.supervisor;

import android.content.Context;
import android.os.SystemClock;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** One-process challenge ledger; a restart invalidates every pending session. */
final class PeerChallengeStore implements PeerTranscriptGate.ReplayStore {
    private static PeerChallengeStore instance;
    private static final long MAX_SESSION_MILLIS = 120_000L;
    private final Map<String, Pending> pending = new HashMap<>();
    private final SecureRandom random = new SecureRandom();

    private static final class Pending {
        final long expiresAt;
        final byte[] ephemeralPoint;
        final PeerProposalBinding proposal = new PeerProposalBinding();

        Pending(long expiresAt, byte[] ephemeralPoint) {
            this.expiresAt = expiresAt;
            this.ephemeralPoint = ephemeralPoint.clone();
        }
    }

    static synchronized PeerChallengeStore get(Context context) {
        if (context == null) throw new IllegalArgumentException("context required");
        if (instance == null) instance = new PeerChallengeStore();
        return instance;
    }

    private PeerChallengeStore() { }

    synchronized byte[] issue(byte[] ephemeralPoint) {
        if (ephemeralPoint == null || ephemeralPoint.length != 65 || ephemeralPoint[0] != 4)
            throw new IllegalArgumentException("local P-256 ephemeral point required");
        long now = SystemClock.elapsedRealtime();
        pending.entrySet().removeIf(entry -> entry.getValue().expiresAt <= now);
        byte[] challenge = new byte[32];
        String key;
        do {
            random.nextBytes(challenge);
            key = PixelProtocolV1.toHex(challenge);
        } while (zero(challenge) || pending.containsKey(key));
        pending.put(key, new Pending(now + MAX_SESSION_MILLIS, ephemeralPoint));
        return challenge.clone();
    }

    synchronized boolean isPending(byte[] challenge, byte[] ephemeralPoint) {
        if (challenge == null || challenge.length != 32
                || ephemeralPoint == null || ephemeralPoint.length != 65) return false;
        Pending record = pending.get(PixelProtocolV1.toHex(challenge));
        return record != null && record.expiresAt > SystemClock.elapsedRealtime()
                && Arrays.equals(record.ephemeralPoint, ephemeralPoint);
    }

    /** A sender challenge may authorize one canonical transcript and peer key. */
    synchronized boolean bindProposal(byte[] challenge, byte[] ephemeralPoint,
                                      byte[] transcriptHash, byte[] recipientKey) {
        if (!isPending(challenge, ephemeralPoint)) return false;
        Pending record = pending.get(PixelProtocolV1.toHex(challenge));
        return record.proposal.bind(transcriptHash, recipientKey);
    }

    synchronized boolean consumeBoundProposal(byte[] challenge, byte[] ephemeralPoint,
                                               byte[] transcriptHash, byte[] recipientKey) {
        if (recipientKey == null || !isPending(challenge, ephemeralPoint)) return false;
        Pending record = pending.get(PixelProtocolV1.toHex(challenge));
        if (!record.proposal.matches(transcriptHash, recipientKey)) return false;
        return consume(challenge, ephemeralPoint, transcriptHash);
    }

    @Override public synchronized boolean consume(byte[] challenge, byte[] ephemeralPoint,
                                                  byte[] transcriptHash) {
        if (challenge == null || challenge.length != 32
                || ephemeralPoint == null || ephemeralPoint.length != 65
                || transcriptHash == null || transcriptHash.length != 32) return false;
        String key = PixelProtocolV1.toHex(challenge);
        Pending record = pending.get(key);
        if (record == null || record.expiresAt <= SystemClock.elapsedRealtime()
                || !Arrays.equals(record.ephemeralPoint, ephemeralPoint)
                || !record.proposal.allowsConsume(transcriptHash)) return false;
        pending.remove(key);
        return true;
    }

    private static boolean zero(byte[] bytes) {
        for (byte b : bytes) if (b != 0) return false;
        return true;
    }
}
