package com.edgetee.supervisor;

import java.util.Arrays;

/** One challenge authorizes one transcript and one counterparty key. */
public final class PeerProposalBinding {
    private byte[] hash, peerKey;

    public synchronized boolean bind(byte[] transcriptHash, byte[] publicKey) {
        if (transcriptHash == null || transcriptHash.length != 32
                || publicKey == null || (publicKey.length != 33
                    && publicKey.length != 65)) return false;
        if (hash == null) {
            hash = transcriptHash.clone();
            peerKey = publicKey.clone();
        }
        return matches(transcriptHash, publicKey);
    }

    public synchronized boolean matches(byte[] transcriptHash, byte[] publicKey) {
        return hash != null && Arrays.equals(hash, transcriptHash)
                && Arrays.equals(peerKey, publicKey);
    }

    public synchronized boolean allowsConsume(byte[] transcriptHash) {
        return hash == null || Arrays.equals(hash, transcriptHash);
    }
}
