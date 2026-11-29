package com.edgetee.supervisor;

/** The recipient's admitted process-key signature binds the exact proposal. */
final class PixelPeerReceipt {
    private PixelPeerReceipt() { }

    static byte[] sign(PeerTranscriptGate.Decision decision) throws Exception {
        if (decision == null) throw new SecurityException("accepted peer decision required");
        // Decision can only be constructed after finalized sender/local policy,
        // transcript signature and one-time local challenge verification.
        return ProcessPeerKey.signAcceptance(decision);
    }
}
