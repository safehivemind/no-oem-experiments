package com.edgetee.supervisor;

import java.util.Arrays;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;

/** Checks a directed peer message after platform evidence and finalized policy verification. */
public final class PeerTranscriptGate {
    private PeerTranscriptGate() { }

    /** The implementation authenticates member/category/key policy from the
     * finalized application state. The admission adapter checks platform
     * evidence at execute; raw evidence stays in the reviewer archive. */
    public interface Authority {
        Identity authenticateSender(PixelProtocolV1.Transcript transcript) throws Exception;
        Identity authenticateRecipient(PixelProtocolV1.Transcript transcript) throws Exception;
        void requireFinalizedPolicy(PixelProtocolV1.Transcript transcript) throws Exception;
    }

    /** Atomic consume of a locally issued challenge. Pending sessions vanish
     * on process restart, so an old transcript cannot be resumed afterward. */
    public interface ReplayStore {
        boolean consume(byte[] recipientChallenge, byte[] recipientEphemeral,
                        byte[] transcriptHash) throws Exception;
    }

    public static final class Identity {
        private final byte[] member;
        private final byte[] category;
        private final byte[] signingKey;
        private final byte[] admittedKeyHash;
        private final boolean secp256k1;
        private final boolean rawSignature;

        public Identity(byte[] member, byte[] category, byte[] signingKey,
                        byte[] admittedKeyHash, boolean secp256k1, boolean rawSignature) {
            this.member = copy(member, 32);
            this.category = copy(category, 32);
            this.signingKey = copy(signingKey, secp256k1 ? 33 : 65);
            this.admittedKeyHash = copy(admittedKeyHash, 32);
            if (!Arrays.equals(Keccak256.digest(this.signingKey), this.admittedKeyHash))
                throw new SecurityException("peer key differs from admitted session key hash");
            this.secp256k1 = secp256k1;
            this.rawSignature = rawSignature;
        }
    }

    public static final class Decision {
        private static final byte[] ACCEPTANCE_DOMAIN =
                "No-OEM peer acceptance v1".getBytes(StandardCharsets.US_ASCII);
        private final byte[] transcriptHash;
        private final byte[] senderMember;
        private final byte[] recipientMember;
        private final byte[] scope;
        private final byte[] peerSignatureHash;
        private final int action;

        private Decision(PixelProtocolV1.Transcript transcript, byte[] hash,
                         byte[] peerSignature) throws Exception {
            transcriptHash = hash.clone();
            senderMember = transcript.senderMember.clone();
            recipientMember = transcript.recipientMember.clone();
            scope = transcript.scope.clone();
            peerSignatureHash = MessageDigest.getInstance("SHA-256").digest(peerSignature);
            action = transcript.action;
        }

        public byte[] transcriptHash() { return transcriptHash.clone(); }
        public byte[] senderMember() { return senderMember.clone(); }
        public byte[] recipientMember() { return recipientMember.clone(); }
        public byte[] scope() { return scope.clone(); }
        public int action() { return action; }

        /** Exact 121 bytes signed by the accepting member's admitted key. */
        public byte[] acceptanceBytes() {
            return PeerTranscriptGate.acceptanceBytes(
                    transcriptHash, recipientMember, peerSignatureHash);
        }
    }

    static byte[] recipientAcceptanceBytes(PixelProtocolV1.Transcript transcript,
                                           byte[] senderSignature) throws Exception {
        if (senderSignature == null || senderSignature.length == 0)
            throw new SecurityException("sender signature required");
        return acceptanceBytes(PixelProtocolV1.transcriptHash(transcript),
                transcript.recipientMember,
                MessageDigest.getInstance("SHA-256").digest(senderSignature));
    }

    private static byte[] acceptanceBytes(byte[] transcriptHash, byte[] member,
                                          byte[] signatureHash) {
        byte[] out = new byte[121];
        byte[] domain = Decision.ACCEPTANCE_DOMAIN;
        System.arraycopy(domain, 0, out, 0, domain.length);
        System.arraycopy(transcriptHash, 0, out, domain.length, 32);
        System.arraycopy(member, 0, out, domain.length + 32, 32);
        System.arraycopy(signatureHash, 0, out, domain.length + 64, 32);
        return out;
    }

    public static Decision accept(byte[] wire, byte[] signature, byte[] localMember,
                                  byte[] localCategory, byte[] localChallenge,
                                  byte[] localAdmittedKeyHash,
                                  long trustedTimeSeconds, Authority authority,
                                  ReplayStore replay) throws Exception {
        if (authority == null || replay == null || trustedTimeSeconds < 0)
            throw new SecurityException("peer authority, replay store and time required");
        PixelProtocolV1.Transcript t = PixelProtocolV1.decode(wire);
        if (!Arrays.equals(t.application, PixelProtocolV1.DEPLOYED_APPLICATION)
                || !Arrays.equals(t.runId, PixelProtocolV1.DEPLOYED_RUN_ID)
                || !Arrays.equals(t.recipientMember, copy(localMember, 32))
                || !Arrays.equals(t.recipientCategory, copy(localCategory, 32))
                || !Arrays.equals(t.recipientChallenge, copy(localChallenge, 32))
                || t.expiry <= trustedTimeSeconds || t.policyBlockNumber < 0)
            throw new SecurityException("wrong recipient, application, challenge or expiry");
        // Scope zero is the overall key; category transfers cannot cross categories.
        if (t.action == 2 && !zero(t.scope)
                && (!Arrays.equals(t.scope, t.senderCategory)
                    || !Arrays.equals(t.scope, t.recipientCategory)))
            throw new SecurityException("category transfer crossed scopes");
        authority.requireFinalizedPolicy(t);
        Identity recipient = authority.authenticateRecipient(t);
        if (recipient == null || !Arrays.equals(recipient.member, t.recipientMember)
                || !Arrays.equals(recipient.category, t.recipientCategory)
                || !Arrays.equals(recipient.admittedKeyHash, copy(localAdmittedKeyHash, 32))
                || recipient.secp256k1)
            throw new SecurityException("local identity is not admitted to the recipient slot");
        Identity sender = authority.authenticateSender(t);
        if (sender == null || !Arrays.equals(sender.member, t.senderMember)
                || !Arrays.equals(sender.category, t.senderCategory))
            throw new SecurityException("sender evidence does not match transcript");
        boolean valid = sender.secp256k1
                ? PixelProtocolV1.verifyK1Identity(t,
                        PixelProtocolV1.expandK1Point(sender.signingKey),
                        signature, sender.rawSignature)
                : PixelProtocolV1.verifyP256Identity(t, sender.signingKey,
                        signature, sender.rawSignature);
        if (!valid) throw new SecurityException("invalid peer identity signature");
        byte[] hash = PixelProtocolV1.transcriptHash(t);
        if (!replay.consume(t.recipientChallenge.clone(), t.recipientEphemeral.clone(),
                hash.clone()))
            throw new SecurityException("replayed or altered local session");
        return new Decision(t, hash, signature);
    }

    private static byte[] copy(byte[] value, int length) {
        if (value == null || value.length != length)
            throw new IllegalArgumentException("expected " + length + " bytes");
        return value.clone();
    }

    private static boolean zero(byte[] value) {
        for (byte b : value) if (b != 0) return false;
        return true;
    }
}
