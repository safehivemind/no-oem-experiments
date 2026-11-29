package com.edgetee.supervisor;

import android.content.Context;
import android.os.SystemClock;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;

/** Local peer decision and recipient receipt. Transport supplies only bytes. */
final class PixelPeerExchange {
    private PixelPeerExchange() { }
    private static final ExactParcelCache RELEASES = new ExactParcelCache();
    private static final ExactParcelCache IMPORTS = new ExactParcelCache();

    static final class Released {
        final byte[] envelope, digest, parcelSignature;
        Released(byte[] envelope, byte[] digest, byte[] parcelSignature) {
            this.envelope = envelope.clone();
            this.digest = digest.clone();
            this.parcelSignature = parcelSignature.clone();
        }
        byte[] packed() {
            byte[] out = new byte[156];
            System.arraycopy(envelope, 0, out, 0, 60);
            System.arraycopy(digest, 0, out, 60, 32);
            System.arraycopy(parcelSignature, 0, out, 92, 64);
            return out;
        }
        static Released unpack(byte[] packed) {
            if (packed.length != 156) throw new SecurityException("bad cached parcel");
            return new Released(Arrays.copyOfRange(packed, 0, 60),
                    Arrays.copyOfRange(packed, 60, 92),
                    Arrays.copyOfRange(packed, 92, 156));
        }
    }

    static final class Prepared {
        final byte[] challenge;
        final byte[] ephemeralPoint;
        private final PrivateKey ephemeralPrivate;
        private byte[] proposalHash, recipientKey, proposalSignature;

        private Prepared(byte[] challenge, byte[] ephemeralPoint, PrivateKey ephemeralPrivate) {
            this.challenge = challenge.clone();
            this.ephemeralPoint = ephemeralPoint.clone();
            this.ephemeralPrivate = ephemeralPrivate;
        }

        synchronized byte[] signProposal(byte[] localMember,
                PixelProtocolV1.Transcript transcript, byte[] key) throws Exception {
            byte[] hash = PixelProtocolV1.transcriptHash(transcript);
            if (proposalHash != null) {
                if (!Arrays.equals(proposalHash, hash)
                        || !Arrays.equals(recipientKey, key))
                    throw new SecurityException("prepared proposal changed");
                return proposalSignature.clone();
            }
            byte[] signature = ProcessPeerKey.signTranscript(localMember, transcript);
            proposalHash = hash;
            recipientKey = key.clone();
            proposalSignature = signature.clone();
            return signature;
        }

        synchronized byte[] proposalSignature(byte[] hash) {
            if (proposalHash == null || !Arrays.equals(proposalHash, hash))
                throw new SecurityException("sender proposal missing or changed");
            return proposalSignature.clone();
        }

        synchronized byte[] recipientKey(byte[] hash) {
            if (proposalHash == null || !Arrays.equals(proposalHash, hash))
                throw new SecurityException("sender proposal missing or changed");
            return recipientKey.clone();
        }
    }

    static final class Accepted {
        final PeerTranscriptGate.Decision decision;
        final byte[] recipientReceiptSignature;
        final byte[] recipientTranscriptSignature;
        final byte[] senderKey;
        final PeerSessionDeadline deadline;
        private final PrivateKey recipientEphemeralPrivate;

        private Accepted(PeerTranscriptGate.Decision decision, byte[] receiptSignature,
                         byte[] transcriptSignature, byte[] senderKey,
                         PeerSessionDeadline deadline,
                         PrivateKey ephemeralPrivate) {
            this.decision = decision;
            this.recipientReceiptSignature = receiptSignature.clone();
            this.recipientTranscriptSignature = transcriptSignature.clone();
            this.senderKey = senderKey.clone();
            this.deadline = deadline;
            this.recipientEphemeralPrivate = ephemeralPrivate;
        }

    }

    static Prepared prepare(Context context) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ephemeral = generator.generateKeyPair();
        byte[] point = PixelProtocolV1.p256PublicPoint(ephemeral.getPublic());
        byte[] challenge = PeerChallengeStore.get(context).issue(point);
        return new Prepared(challenge, point, ephemeral.getPrivate());
    }

    static byte[] propose(Context context, Prepared prepared, byte[] transcriptWire,
                          byte[] recipientPeerKey, byte[] localMember) throws Exception {
        if (context == null || prepared == null || localMember == null
                || localMember.length != 32)
            throw new SecurityException("local prepared peer session required");
        PixelProtocolV1.Transcript t = PixelProtocolV1.decode(transcriptWire);
        if (!Arrays.equals(t.application, PixelProtocolV1.DEPLOYED_APPLICATION)
                || !Arrays.equals(t.runId, PixelProtocolV1.DEPLOYED_RUN_ID)
                || !Arrays.equals(t.senderMember, localMember)
                || !Arrays.equals(t.senderCategory, PixelProtocolV1.PIXEL_CATEGORY)
                || !Arrays.equals(t.senderChallenge, prepared.challenge)
                || !Arrays.equals(t.senderEphemeral, prepared.ephemeralPoint)
                || t.expiry <= System.currentTimeMillis() / 1000L
                || !PeerChallengeStore.get(context).isPending(prepared.challenge,
                        prepared.ephemeralPoint))
            throw new SecurityException("wrong or expired local proposal");
        JSONObject pair = LightClientBridge.verifiedPeerPairPolicy(context,
                hex(t.senderMember), hex(t.senderCategory),
                hex(t.recipientMember), hex(t.recipientCategory));
        if (!hex(t.policyBlockHash).equalsIgnoreCase(pair.optString("block_hash"))
                || pair.optLong("block_number", -1) != t.policyBlockNumber)
            throw new SecurityException("proposal uses wrong finalized policy block");
        JSONArray peers = pair.getJSONArray("peers");
        if (isOverall(t.scope)) {
            if (!peers.getJSONObject(0).optBoolean("overall_eligible")
                    || !peers.getJSONObject(1).optBoolean("overall_eligible"))
                throw new SecurityException("peer category cannot use overall scope");
        } else if (!Arrays.equals(t.scope, t.senderCategory)
                || !Arrays.equals(t.scope, t.recipientCategory)) {
            throw new SecurityException("peer category differs from requested scope");
        }
        if (!hex(ProcessPeerKey.sessionKeyHash()).equalsIgnoreCase(
                peers.getJSONObject(0).getString("session_key_hash"))
                || !hex(PixelProtocolV1.peerKeyHash(recipientPeerKey)).equalsIgnoreCase(
                        peers.getJSONObject(1).getString("session_key_hash")))
            throw new SecurityException("proposal peer keys differ from admission");
        if (!PeerChallengeStore.get(context).bindProposal(prepared.challenge,
                prepared.ephemeralPoint, PixelProtocolV1.transcriptHash(t),
                recipientPeerKey))
            throw new SecurityException("proposal challenge already bound to another peer");
        return prepared.signProposal(localMember, t, recipientPeerKey);
    }

    static Accepted accept(Context context, Prepared prepared, byte[] transcriptWire,
                           byte[] senderSignature, byte[] serializedSenderKey,
                           byte[] localMember, byte[] localCategory) throws Exception {
        if (prepared == null) throw new SecurityException("local prepare is required");
        if (!Arrays.equals(localCategory, PixelProtocolV1.PIXEL_CATEGORY))
            throw new SecurityException("recipient category is not the pinned Pixel category");
        FinalizedPeerAuthority authority = new FinalizedPeerAuthority(context, serializedSenderKey);
        byte[] localKeyHash = ProcessPeerKey.sessionKeyHash();
        PixelProtocolV1.Transcript transcript = PixelProtocolV1.decode(transcriptWire);
        if (!PeerChallengeStore.get(context).bindProposal(prepared.challenge,
                prepared.ephemeralPoint, PixelProtocolV1.transcriptHash(transcript),
                serializedSenderKey))
            throw new SecurityException("recipient challenge already bound to another peer");
        PeerTranscriptGate.Decision decision = PeerTranscriptGate.accept(transcriptWire,
                senderSignature, localMember, localCategory, prepared.challenge,
                localKeyHash, System.currentTimeMillis() / 1000,
                authority, PeerChallengeStore.get(context));
        return new Accepted(decision, PixelPeerReceipt.sign(decision),
                ProcessPeerKey.signAcceptedTranscript(decision, transcript), serializedSenderKey,
                PeerSessionDeadline.accepted(SystemClock.elapsedRealtime(),
                        System.currentTimeMillis() / 1000L, transcript.expiry),
                prepared.ephemeralPrivate);
    }

    static synchronized byte[] receiveScopeSeed(Context context, Accepted accepted,
                                   byte[] transcriptWire, byte[] envelope,
                                   byte[] parcelSignature) throws Exception {
        PixelProtocolV1.Transcript transcript = PixelProtocolV1.decode(transcriptWire);
        if (transcript.action != 2 || envelope == null || envelope.length != 60
                || parcelSignature == null)
            throw new SecurityException("complete action-2 parcel required");
        byte[] binding = new byte[envelope.length + parcelSignature.length];
        System.arraycopy(envelope, 0, binding, 0, envelope.length);
        System.arraycopy(parcelSignature, 0, binding, envelope.length,
                parcelSignature.length);
        byte[] cached = IMPORTS.get(transcriptWire, binding);
        if (cached != null) return cached;
        if (accepted == null) throw new SecurityException("accepted transfer required");
        if (transcript.action != 2 || !Arrays.equals(
                PixelProtocolV1.transcriptHash(transcript), accepted.decision.transcriptHash())
                || !Arrays.equals(transcript.recipientMember,
                        accepted.decision.recipientMember()))
            throw new SecurityException("transfer differs from accepted peer decision");
        if (transcript.expiry <= System.currentTimeMillis() / 1000L)
            throw new SecurityException("accepted transfer expired");
        accepted.deadline.requireFresh(SystemClock.elapsedRealtime());
        IMPORTS.requireCapacity(transcriptWire);
        if (!ParcelReceiptV1.verifyDonor(transcriptWire, envelope,
                accepted.recipientReceiptSignature, parcelSignature, accepted.senderKey))
            throw new SecurityException("donor parcel receipt invalid");
        byte[] seed = PixelProtocolV1.openScopeSeed(transcript,
                accepted.recipientEphemeralPrivate, envelope);
        try {
            ProcessScopeSeeds.receive(context, transcript.scope, seed,
                    transcript.expiry, () -> requireCurrentReceiverPolicy(
                            context, transcript, accepted.senderKey,
                            accepted.deadline));
            byte[] digest = ProcessScopeSeeds.recordAcceptedEnvelope(transcript.scope, envelope);
            IMPORTS.put(transcriptWire, binding, digest);
            return digest;
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /** A donor releases only an encrypted seed after the recipient's exact
     * signed acceptance and a new finalized policy/commitment check. */
    static synchronized Released releaseScopeSeed(Context context, Prepared prepared,
                                   byte[] transcriptWire,
                                   byte[] recipientReceiptSignature) throws Exception {
        if (context == null || recipientReceiptSignature == null)
            throw new SecurityException("complete donor release evidence required");
        PixelProtocolV1.Transcript t = PixelProtocolV1.decode(transcriptWire);
        if (t.action != 2) throw new SecurityException("action-2 parcel required");
        byte[] cached = RELEASES.get(transcriptWire, recipientReceiptSignature);
        if (cached != null) return Released.unpack(cached);
        if (prepared == null) throw new SecurityException("pending donor session required");
        byte[] transcriptHash = PixelProtocolV1.transcriptHash(t);
        byte[] senderSignature = prepared.proposalSignature(transcriptHash);
        byte[] recipientPeerKey = prepared.recipientKey(transcriptHash);
        if (t.action != 2 || !Arrays.equals(t.application, PixelProtocolV1.DEPLOYED_APPLICATION)
                || !Arrays.equals(t.runId, PixelProtocolV1.DEPLOYED_RUN_ID)
                || !Arrays.equals(t.senderCategory, PixelProtocolV1.PIXEL_CATEGORY)
                || !Arrays.equals(t.senderChallenge, prepared.challenge)
                || !Arrays.equals(t.senderEphemeral, prepared.ephemeralPoint)
                || t.expiry <= System.currentTimeMillis() / 1000L
                || !PeerChallengeStore.get(context).isPending(prepared.challenge,
                        prepared.ephemeralPoint))
            throw new SecurityException("wrong or expired donor session");
        byte[] senderPoint = ProcessPeerKey.admittedPublicPoint(t.senderMember);
        if (!PixelProtocolV1.verifyP256Signature(transcriptWire, senderPoint,
                senderSignature, true))
            throw new SecurityException("donor transcript signature invalid");
        JSONObject pair = LightClientBridge.verifiedPeerPairPolicy(context,
                hex(t.senderMember), hex(t.senderCategory),
                hex(t.recipientMember), hex(t.recipientCategory));
        JSONArray peers = pair.getJSONArray("peers");
        JSONObject donor = peers.getJSONObject(0), recipient = peers.getJSONObject(1);
        if (!hex(ProcessPeerKey.sessionKeyHash()).equalsIgnoreCase(
                    donor.getString("session_key_hash"))
                || !hex(PixelProtocolV1.peerKeyHash(recipientPeerKey)).equalsIgnoreCase(
                    recipient.getString("session_key_hash")))
            throw new SecurityException("current donor or recipient key differs");
        if (isOverall(t.scope)) {
            if (!donor.optBoolean("overall_eligible")
                    || !recipient.optBoolean("overall_eligible"))
                throw new SecurityException("overall transfer not authorized");
        } else if (!Arrays.equals(t.scope, t.senderCategory)
                || !Arrays.equals(t.scope, t.recipientCategory)) {
            throw new SecurityException("category transfer crossed scopes");
        }
        String family = recipient.getString("family");
        byte[] acceptance = PeerTranscriptGate.recipientAcceptanceBytes(t, senderSignature);
        boolean valid;
        if ("0xa9372b482a593d12e2e8f2b5b78641238e2a0f64f863a0b9273e843e8b59cad6"
                .equalsIgnoreCase(family)) {
            valid = PixelProtocolV1.verifyK1Signature(acceptance,
                    PixelProtocolV1.expandK1Point(recipientPeerKey),
                    recipientReceiptSignature, false);
        } else if ("0x4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b"
                .equalsIgnoreCase(family)
                || "0xfbad068e06e4c5be7096a10bde1b56673f8036148c4217d8cce96769dde10128"
                .equalsIgnoreCase(family)) {
            valid = PixelProtocolV1.verifyP256Signature(acceptance, recipientPeerKey,
                    recipientReceiptSignature, true);
        } else {
            throw new SecurityException("unknown admitted recipient family");
        }
        if (!valid) throw new SecurityException("recipient acceptance signature invalid");
        RELEASES.requireCapacity(transcriptWire);
        byte[] seed = ProcessScopeSeeds.seedForTransfer(context, t.scope);
        try {
            byte[] nonce = new byte[12];
            new SecureRandom().nextBytes(nonce);
            byte[] envelope = PixelProtocolV1.sealScopeSeed(t, prepared.ephemeralPrivate,
                    seed, nonce);
            Released release = new Released(envelope, PixelProtocolV1.envelopeDigest(envelope),
                    ProcessPeerKey.signParcelReceipt(t.senderMember, transcriptWire,
                            envelope, recipientReceiptSignature));
            if (!PeerChallengeStore.get(context).consumeBoundProposal(prepared.challenge,
                    prepared.ephemeralPoint, transcriptHash,
                    recipientPeerKey))
                throw new SecurityException("donor challenge already consumed");
            RELEASES.put(transcriptWire, recipientReceiptSignature, release.packed());
            return release;
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    private static void requireCurrentReceiverPolicy(Context context,
            PixelProtocolV1.Transcript t, byte[] senderKey,
            PeerSessionDeadline deadline) throws Exception {
        byte[] recipientPoint = ProcessPeerKey.admittedPublicPoint(t.recipientMember);
        JSONObject pair = LightClientBridge.verifiedPeerPairPolicy(context,
                hex(t.senderMember), hex(t.senderCategory),
                hex(t.recipientMember), hex(t.recipientCategory));
        JSONArray peers = pair.getJSONArray("peers");
        JSONObject sender = peers.getJSONObject(0), recipient = peers.getJSONObject(1);
        PeerImportGate.requireCurrent(t, System.currentTimeMillis() / 1000L,
                PixelProtocolV1.peerKeyHash(senderKey),
                PixelProtocolV1.peerKeyHash(recipientPoint),
                PixelProtocolV1.hex(sender.getString("session_key_hash").substring(2)),
                PixelProtocolV1.hex(recipient.getString("session_key_hash").substring(2)),
                sender.optBoolean("overall_eligible"),
                recipient.optBoolean("overall_eligible"));
        deadline.requireFresh(SystemClock.elapsedRealtime());
    }

    private static String hex(byte[] value) {
        return "0x" + PixelProtocolV1.toHex(value);
    }

    private static boolean isOverall(byte[] scope) {
        for (byte b : scope) if (b != 0) return false;
        return true;
    }
}
