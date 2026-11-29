package com.edgetee.supervisor;

import android.content.Context;
import android.content.pm.ApplicationInfo;

import org.json.JSONObject;

/** Consensus and contract-proof bridge for measured Pixel code. */
final class LightClientBridge {
    private static boolean nativeLoaded;

    static final class VerifiedPixelAdapter {
        private final byte[] address;
        private final boolean overallEligible;

        private VerifiedPixelAdapter(byte[] address, boolean overallEligible) {
            this.address = address.clone();
            this.overallEligible = overallEligible;
        }

        byte[] address() { return address.clone(); }
        boolean overallEligible() { return overallEligible; }
    }

    private LightClientBridge() { }

    private static native String finalizedJson();
    private static native String policyJson(String appHash);
    private static native String peerPolicyJson(String memberId, String categoryId);
    private static native String peerPairPolicyJson(String senderMember, String senderCategory,
            String recipientMember, String recipientCategory);
    private static native String pixelCategoryJson();
    private static native String scopeKeysJson(String scope, String custodyX,
            String custodyY, String applicationX, String applicationY);
    private static native String initialize(Context ctx);

    private static void requireMeasuredInstall(Context ctx) {
        ApplicationInfo ai = ctx.getApplicationInfo();
        boolean updated = (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
        if (updated || !ai.sourceDir.startsWith("/system/"))
            throw new SecurityException("light client is not running from measured /system code");
    }

    private static void requireTlsInitialized(Context ctx) {
        final String status;
        try {
            synchronized (LightClientBridge.class) {
                if (!nativeLoaded) {
                    System.loadLibrary("no_oem_light_client");
                    nativeLoaded = true;
                }
            }
            status = initialize(ctx);
        } catch (UnsatisfiedLinkError error) {
            throw new SecurityException("measured light-client library unavailable", error);
        }
        if (!"ok".equals(status))
            throw new SecurityException(status);
    }

    static JSONObject verifiedFinalizedBlock(Context ctx) throws Exception {
        requireMeasuredInstall(ctx);
        requireTlsInitialized(ctx);
        JSONObject result = new JSONObject(finalizedJson());
        if (!result.optBoolean("ok", false))
            throw new IllegalStateException(result.optString("error", "light client failed"));
        if (!"helios_verified_finality_only".equals(result.optString("authority"))
                || result.optLong("chain_id") != 11155111L
                || result.optBoolean("policy_verified", true))
            throw new SecurityException("unexpected light-client result");
        return result;
    }

    static JSONObject verifiedSigningPolicy(Context ctx, String appHash) throws Exception {
        requireMeasuredInstall(ctx);
        if (appHash == null || !appHash.matches("0x[0-9a-fA-F]{64}"))
            throw new IllegalArgumentException("app hash must be 32-byte hex");
        requireTlsInitialized(ctx);
        JSONObject result = new JSONObject(policyJson(appHash));
        if (!result.optBoolean("ok", false))
            throw new IllegalStateException(result.optString("error", "policy proof failed"));
        JSONObject application = result.optJSONObject("application");
        if (!result.optBoolean("application_account_proof_verified", false)
                || application == null
                || !"0x6aA1136a52EC5f556834e35Bf8B558a53a0581a4"
                    .equalsIgnoreCase(application.optString("address"))
                || !"0xb0deacb6625f229f1a1ec6fc8205fcb670459c2069b18c21c37ea5a20d3ff5c2"
                    .equalsIgnoreCase(application.optString("runtime_code_hash"))
                || application.optLong("application_epoch") != PixelProtocolV1.EPOCH)
            throw new SecurityException("unexpected DemoV1 proof result");
        if (application.optBoolean("paused", true))
            throw new SecurityException("DemoV1 is paused");
        JSONObject registry = result.optJSONObject("app_registry");
        if (!result.optBoolean("app_registry_proof_verified", false)
                || result.optLong("chain_id") != 11155111L
                || registry == null
                || !appHash.equalsIgnoreCase(registry.optString("app_hash"))
                || !"0xe16d3ae695D23E4B06C76B075a70dF6d0aAa2F39"
                    .equalsIgnoreCase(registry.optString("address"))
                || !"0x17f28457a93369f335138ffbf1e3ef4bccc06dfcb768c264522fd31666450e30"
                    .equalsIgnoreCase(registry.optString("runtime_code_hash")))
            throw new SecurityException("unexpected AppRegistry proof result");
        return result;
    }

    /** Authenticated category/member/session-key state at a finalized root.
     * The caller still checks that the presented peer key hashes to the stored
     * session key hash and verifies the fresh transcript signature. */
    static JSONObject verifiedPeerPolicy(Context ctx, String memberId,
                                         String categoryId) throws Exception {
        requireMeasuredInstall(ctx);
        if (memberId == null || !memberId.matches("0x[0-9a-fA-F]{64}")
                || categoryId == null || !categoryId.matches("0x[0-9a-fA-F]{64}"))
            throw new IllegalArgumentException("member and category must be bytes32 hex");
        requireTlsInitialized(ctx);
        JSONObject result = new JSONObject(peerPolicyJson(memberId, categoryId));
        if (!result.optBoolean("ok", false)
                || !result.optBoolean("peer_policy_verified", false)
                || !result.optBoolean("application_account_proof_verified", false)
                || result.optLong("chain_id") != PixelProtocolV1.CHAIN_ID
                || result.optLong("block_age_seconds", Long.MAX_VALUE) > 1800)
            throw new SecurityException("peer membership proof failed");
        JSONObject peer = result.optJSONObject("peer");
        if (peer == null
                || !memberId.equalsIgnoreCase(peer.optString("member_id"))
                || !categoryId.equalsIgnoreCase(peer.optString("category_id"))
                || !peer.optString("session_key_hash").matches("0x[0-9a-fA-F]{64}"))
            throw new SecurityException("wrong peer membership result");
        return result;
    }

    /** Both member proofs come from one Helios run and one finalized root. */
    static JSONObject verifiedPeerPairPolicy(Context ctx, String senderMember,
            String senderCategory, String recipientMember, String recipientCategory)
            throws Exception {
        requireMeasuredInstall(ctx);
        String[] ids = {senderMember, senderCategory, recipientMember, recipientCategory};
        for (String id : ids)
            if (id == null || !id.matches("0x[0-9a-fA-F]{64}"))
                throw new IllegalArgumentException("peer member/category must be bytes32 hex");
        if (senderMember.equalsIgnoreCase(recipientMember))
            throw new SecurityException("sender and recipient are the same member");
        requireTlsInitialized(ctx);
        JSONObject result = new JSONObject(peerPairPolicyJson(senderMember, senderCategory,
                recipientMember, recipientCategory));
        if (!result.optBoolean("ok", false)
                || !result.optBoolean("peer_pair_policy_verified", false)
                || !result.optBoolean("application_account_proof_verified", false)
                || result.optLong("chain_id") != PixelProtocolV1.CHAIN_ID
                || result.optLong("block_age_seconds", Long.MAX_VALUE) > 1800
                || !result.optString("block_hash").matches("0x[0-9a-fA-F]{64}")
                || !result.optString("state_root").matches("0x[0-9a-fA-F]{64}"))
            throw new SecurityException("paired membership proof failed");
        org.json.JSONArray peers = result.optJSONArray("peers");
        if (peers == null || peers.length() != 2)
            throw new SecurityException("wrong paired proof shape");
        String[] expectedMembers = {senderMember, recipientMember};
        String[] expectedCategories = {senderCategory, recipientCategory};
        for (int i = 0; i < 2; i++) {
            JSONObject peer = peers.getJSONObject(i);
            if (!expectedMembers[i].equalsIgnoreCase(peer.optString("member_id"))
                    || !expectedCategories[i].equalsIgnoreCase(peer.optString("category_id"))
                    || !peer.optString("session_key_hash").matches("0x[0-9a-fA-F]{64}"))
                throw new SecurityException("wrong member in paired proof");
        }
        return result;
    }

    /** Finalized, enabled Pixel category and immutable adapter address for admission. */
    static VerifiedPixelAdapter verifiedPixelAdapter(Context ctx) throws Exception {
        requireMeasuredInstall(ctx);
        requireTlsInitialized(ctx);
        JSONObject result = new JSONObject(pixelCategoryJson());
        if (!result.optBoolean("ok", false)
                || !result.optBoolean("pixel_category_verified", false)
                || !result.optBoolean("application_account_proof_verified", false)
                || result.optLong("chain_id") != PixelProtocolV1.CHAIN_ID
                || result.optLong("block_age_seconds", Long.MAX_VALUE) > 1800)
            throw new SecurityException("Pixel category proof failed");
        JSONObject category = result.optJSONObject("pixel_category");
        if (category == null
                || !("0x" + PixelProtocolV1.toHex(PixelProtocolV1.PIXEL_CATEGORY))
                    .equalsIgnoreCase(category.optString("category_id"))
                || !"0x4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b"
                    .equalsIgnoreCase(category.optString("family"))
                || !"0x1f7292372c51bfb41dcf4dc58af4ca976857366f18b903370cc494927bd92a50"
                    .equalsIgnoreCase(category.optString("policy"))
                || !category.optString("adapter").matches("0x[0-9a-fA-F]{40}")
                || !category.optString("adapter_code_hash").matches("0x[0-9a-fA-F]{64}"))
            throw new SecurityException("wrong finalized Pixel category");
        return new VerifiedPixelAdapter(
                PixelProtocolV1.hex(category.getString("adapter").substring(2)),
                category.optBoolean("overall_eligible", false));
    }

    /** Confirms both derived points equal finalized DemoV1 commitments. */
    static JSONObject verifiedScopeKeys(Context ctx, byte[] scope,
                                        byte[] custodyPoint, byte[] applicationPoint)
            throws Exception {
        requireMeasuredInstall(ctx);
        if (scope == null || scope.length != 32 || custodyPoint == null
                || custodyPoint.length != 65 || custodyPoint[0] != 4
                || applicationPoint == null || applicationPoint.length != 65
                || applicationPoint[0] != 4)
            throw new IllegalArgumentException("scope and P-256 points required");
        boolean overall = true;
        for (byte b : scope) overall &= b == 0;
        if (!overall && !java.util.Arrays.equals(scope, PixelProtocolV1.PIXEL_CATEGORY))
            throw new SecurityException("scope outside Pixel category");
        requireTlsInitialized(ctx);
        String hexScope = "0x" + PixelProtocolV1.toHex(scope);
        String custodyX = "0x" + PixelProtocolV1.toHex(
                java.util.Arrays.copyOfRange(custodyPoint, 1, 33));
        String custodyY = "0x" + PixelProtocolV1.toHex(
                java.util.Arrays.copyOfRange(custodyPoint, 33, 65));
        String applicationX = "0x" + PixelProtocolV1.toHex(
                java.util.Arrays.copyOfRange(applicationPoint, 1, 33));
        String applicationY = "0x" + PixelProtocolV1.toHex(
                java.util.Arrays.copyOfRange(applicationPoint, 33, 65));
        JSONObject result = new JSONObject(scopeKeysJson(hexScope, custodyX,
                custodyY, applicationX, applicationY));
        if (!result.optBoolean("ok", false)
                || !result.optBoolean("scope_keys_verified", false)
                || !result.optBoolean("application_account_proof_verified", false)
                || result.optLong("chain_id") != PixelProtocolV1.CHAIN_ID
                || result.optLong("block_age_seconds", Long.MAX_VALUE) > 1800)
            throw new SecurityException("scope-key commitment proof failed");
        JSONObject keys = result.optJSONObject("scope_keys");
        if (keys == null || !hexScope.equalsIgnoreCase(keys.optString("scope"))
                || !custodyX.equalsIgnoreCase(keys.optString("custody_x"))
                || !custodyY.equalsIgnoreCase(keys.optString("custody_y"))
                || !applicationX.equalsIgnoreCase(keys.optString("application_x"))
                || !applicationY.equalsIgnoreCase(keys.optString("application_y")))
            throw new SecurityException("scope proof differs from local derived keys");
        return result;
    }
}
