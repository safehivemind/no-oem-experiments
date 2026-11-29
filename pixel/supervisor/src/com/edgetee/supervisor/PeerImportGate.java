package com.edgetee.supervisor;

import java.util.Arrays;

/** Current finalized membership and transcript lifetime before seed import. */
public final class PeerImportGate {
    private PeerImportGate() { }

    public static void requireCurrent(PixelProtocolV1.Transcript t, long now,
            byte[] senderKeyHash, byte[] recipientKeyHash,
            byte[] currentSenderHash, byte[] currentRecipientHash,
            boolean senderOverall, boolean recipientOverall) {
        if (t == null || t.action != 2 || t.expiry <= now)
            throw new SecurityException("accepted transfer expired or wrong action");
        if (!Arrays.equals(senderKeyHash, currentSenderHash)
                || !Arrays.equals(recipientKeyHash, currentRecipientHash))
            throw new SecurityException("sender or recipient no longer admitted");
        boolean overall = true;
        for (byte b : t.scope) if (b != 0) overall = false;
        if (overall) {
            if (!senderOverall || !recipientOverall)
                throw new SecurityException("overall transfer no longer authorized");
        } else if (!Arrays.equals(t.scope, t.senderCategory)
                || !Arrays.equals(t.scope, t.recipientCategory)) {
            throw new SecurityException("category transfer crossed scopes");
        }
    }
}
