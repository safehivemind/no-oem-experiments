package com.edgetee.supervisor;

import android.content.Context;
import org.json.JSONObject;
import java.util.Arrays;

/** Binds presented and process-held peer keys to one finalized DemoV1 state. */
final class FinalizedPeerAuthority implements PeerTranscriptGate.Authority {
    private static final String DSTACK_FAMILY =
            "0xa9372b482a593d12e2e8f2b5b78641238e2a0f64f863a0b9273e843e8b59cad6";
    private static final String PIXEL_FAMILY =
            "0x4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b";
    private static final String SILABS_FAMILY =
            "0xfbad068e06e4c5be7096a10bde1b56673f8036148c4217d8cce96769dde10128";

    private final Context context;
    private final byte[] presentedSenderKey;
    private JSONObject sender, recipient;
    private byte[] checkedTranscriptHash;
    private boolean attempted;

    FinalizedPeerAuthority(Context context, byte[] presentedSenderKey) throws Exception {
        if (context == null || presentedSenderKey == null)
            throw new IllegalArgumentException("context and peer key required");
        this.context = context.getApplicationContext();
        this.presentedSenderKey = presentedSenderKey.clone();
    }

    @Override public synchronized void requireFinalizedPolicy(PixelProtocolV1.Transcript t)
            throws Exception {
        if (attempted) throw new SecurityException("peer authority is one-use");
        attempted = true;
        JSONObject pair = LightClientBridge.verifiedPeerPairPolicy(context,
                hex(t.senderMember), hex(t.senderCategory),
                hex(t.recipientMember), hex(t.recipientCategory));
        if (!hex(t.policyBlockHash).equalsIgnoreCase(pair.optString("block_hash"))
                || pair.optLong("block_number", -1) != t.policyBlockNumber)
            throw new SecurityException("peer policies differ from selected finalized block");
        org.json.JSONArray peers = pair.getJSONArray("peers");
        JSONObject s = peers.getJSONObject(0);
        JSONObject r = peers.getJSONObject(1);
        if (zero(t.scope)) {
            if (!s.optBoolean("overall_eligible") || !r.optBoolean("overall_eligible"))
                throw new SecurityException("peer category cannot use overall scope");
        } else if (!Arrays.equals(t.scope, t.senderCategory)
                || !Arrays.equals(t.scope, t.recipientCategory)) {
            throw new SecurityException("peer category differs from requested scope");
        }
        sender = s;
        recipient = r;
        checkedTranscriptHash = PixelProtocolV1.transcriptHash(t);
    }

    @Override public PeerTranscriptGate.Identity authenticateSender(
            PixelProtocolV1.Transcript t) throws Exception {
        if (sender == null || !Arrays.equals(checkedTranscriptHash,
                PixelProtocolV1.transcriptHash(t)))
            throw new SecurityException("finalized policy not checked for this transcript");
        return identity(t.senderMember, t.senderCategory, presentedSenderKey, sender);
    }

    @Override public PeerTranscriptGate.Identity authenticateRecipient(
            PixelProtocolV1.Transcript t) throws Exception {
        if (recipient == null || !Arrays.equals(checkedTranscriptHash,
                PixelProtocolV1.transcriptHash(t)))
            throw new SecurityException("finalized policy not checked for this transcript");
        if (!PIXEL_FAMILY.equalsIgnoreCase(recipient.getString("family")))
            throw new SecurityException("local recipient is not the Pixel category");
        return identity(t.recipientMember, t.recipientCategory,
                ProcessPeerKey.admittedPublicPoint(t.recipientMember), recipient);
    }

    private static PeerTranscriptGate.Identity identity(byte[] member, byte[] category,
            byte[] serializedKey, JSONObject policy) throws Exception {
        String family = policy.getString("family");
        boolean k1;
        if (DSTACK_FAMILY.equalsIgnoreCase(family)) k1 = true;
        else if (PIXEL_FAMILY.equalsIgnoreCase(family)
                || SILABS_FAMILY.equalsIgnoreCase(family)) k1 = false;
        else throw new SecurityException("unknown admitted peer family");
        byte[] storedHash = PixelProtocolV1.hex(
                policy.getString("session_key_hash").substring(2));
        return new PeerTranscriptGate.Identity(member, category, serializedKey,
                storedHash, k1, !k1);
    }

    private static String hex(byte[] bytes) { return "0x" + PixelProtocolV1.toHex(bytes); }

    private static boolean zero(byte[] bytes) {
        for (byte b : bytes) if (b != 0) return false;
        return true;
    }
}
