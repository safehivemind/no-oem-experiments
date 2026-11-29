package com.edgetee.supervisor;

import android.content.Context;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Plaintext scope seeds and derived keys never leave this process. */
final class ProcessScopeSeeds {
    private static final Map<String, byte[]> seeds = new HashMap<>();
    private static final Map<String, byte[]> receiptDigests = new HashMap<>();

    static final class GraffitiSignatures {
        final byte[] raw, categorySignature, overallSignature;

        GraffitiSignatures(byte[] raw, byte[] categorySignature, byte[] overallSignature) {
            this.raw = raw.clone();
            this.categorySignature = categorySignature.clone();
            this.overallSignature = overallSignature.clone();
        }
    }

    private ProcessScopeSeeds() { }

    interface TransferPolicyCheck { void require() throws Exception; }

    /** An admitted recipient may retain a transferred seed only after the
     * two derived points match current finalized DemoV1 commitments. */
    static synchronized void receive(Context context, byte[] scope, byte[] seed)
            throws Exception {
        receive(context, scope, seed, Long.MAX_VALUE, null);
    }

    static synchronized void receive(Context context, byte[] scope, byte[] seed,
                                     long expiresAtSeconds,
                                     TransferPolicyCheck currentPolicy) throws Exception {
        byte[] member = ProcessPeerKey.admittedMember();
        if (context == null || scope == null || scope.length != 32
                || seed == null || seed.length != 32)
            throw new IllegalArgumentException("scope and 32-byte seed required");
        if (!zero(scope) && !Arrays.equals(scope, PixelProtocolV1.PIXEL_CATEGORY))
            throw new SecurityException("scope outside Pixel policy");
        if (!Arrays.equals(member, SupervisorService.confirmProcessPeerAdmission(context)))
            throw new SecurityException("current Pixel membership differs");
        PrivateKey custody = PixelProtocolV1.deriveScopeKey(seed,
                PixelProtocolV1.DEPLOYED_APPLICATION, scope, "custody");
        PrivateKey application = PixelProtocolV1.deriveScopeKey(seed,
                PixelProtocolV1.DEPLOYED_APPLICATION, scope, "application");
        LightClientBridge.verifiedScopeKeys(context, scope,
                PixelProtocolV1.scopePublicPoint(custody),
                PixelProtocolV1.scopePublicPoint(application));
        if (currentPolicy != null) currentPolicy.require();
        if (expiresAtSeconds <= System.currentTimeMillis() / 1000L)
            throw new SecurityException("transfer expired before seed import");
        String key = PixelProtocolV1.toHex(scope);
        byte[] previous = seeds.put(key, seed.clone());
        if (previous != null) Arrays.fill(previous, (byte) 0);
    }

    /** Suffix-only application signing; no raw-message or digest entry point. */
    static synchronized GraffitiSignatures signBoth(Context context, byte[] utf8Suffix)
            throws Exception {
        if (context == null) throw new IllegalArgumentException("context required");
        byte[] member = ProcessPeerKey.admittedMember();
        if (!Arrays.equals(member,
                SupervisorService.confirmProcessPeerAdmission(context)))
            throw new SecurityException("current Pixel membership differs");
        byte[] category = PixelProtocolV1.PIXEL_CATEGORY;
        byte[] overall = new byte[32];
        byte[] categorySeed = seeds.get(PixelProtocolV1.toHex(category));
        byte[] overallSeed = seeds.get(PixelProtocolV1.toHex(overall));
        if (categorySeed == null || overallSeed == null)
            throw new SecurityException("category and overall scope recovery required");
        byte[] raw = GraffitiMessage.fromUtf8Suffix(utf8Suffix);
        PrivateKey categoryKey = PixelProtocolV1.deriveScopeKey(categorySeed,
                PixelProtocolV1.DEPLOYED_APPLICATION, category, "application");
        PrivateKey overallKey = PixelProtocolV1.deriveScopeKey(overallSeed,
                PixelProtocolV1.DEPLOYED_APPLICATION, overall, "application");
        return new GraffitiSignatures(raw,
                PixelProtocolV1.signApplication(categoryKey, raw,
                        PixelProtocolV1.DEPLOYED_APPLICATION, category, PixelProtocolV1.EPOCH),
                PixelProtocolV1.signApplication(overallKey, raw,
                        PixelProtocolV1.DEPLOYED_APPLICATION, overall, PixelProtocolV1.EPOCH));
    }

    /** Donor release remains inside the measured process. Recheck current
     * membership and the on-chain key commitments immediately before sealing. */
    static synchronized byte[] seedForTransfer(Context context, byte[] scope)
            throws Exception {
        if (context == null || scope == null || scope.length != 32
                || (!zero(scope) && !Arrays.equals(scope, PixelProtocolV1.PIXEL_CATEGORY)))
            throw new SecurityException("scope outside Pixel policy");
        byte[] member = ProcessPeerKey.admittedMember();
        if (!Arrays.equals(member, SupervisorService.confirmProcessPeerAdmission(context)))
            throw new SecurityException("current Pixel membership differs");
        byte[] stored = seeds.get(PixelProtocolV1.toHex(scope));
        if (stored == null) throw new SecurityException("scope seed unavailable after restart");
        PrivateKey custody = PixelProtocolV1.deriveScopeKey(stored,
                PixelProtocolV1.DEPLOYED_APPLICATION, scope, "custody");
        PrivateKey application = PixelProtocolV1.deriveScopeKey(stored,
                PixelProtocolV1.DEPLOYED_APPLICATION, scope, "application");
        LightClientBridge.verifiedScopeKeys(context, scope,
                PixelProtocolV1.scopePublicPoint(custody),
                PixelProtocolV1.scopePublicPoint(application));
        return stored.clone();
    }

    static synchronized byte[] recordAcceptedEnvelope(byte[] scope, byte[] envelope)
            throws Exception {
        if (scope == null || scope.length != 32 || envelope == null || envelope.length != 60
                || !seeds.containsKey(PixelProtocolV1.toHex(scope)))
            throw new SecurityException("accepted scope seed required for receipt");
        byte[] digest = PixelProtocolV1.envelopeDigest(envelope);
        receiptDigests.put(PixelProtocolV1.toHex(scope), digest);
        return digest.clone();
    }

    static synchronized byte[] acceptedEnvelopeDigest(byte[] scope) {
        if (scope == null || scope.length != 32)
            throw new SecurityException("scope required for receipt");
        byte[] digest = receiptDigests.get(PixelProtocolV1.toHex(scope));
        if (digest == null) throw new SecurityException("no accepted transfer in this process");
        return digest.clone();
    }

    static synchronized void clear() {
        for (byte[] seed : seeds.values()) Arrays.fill(seed, (byte) 0);
        seeds.clear();
        receiptDigests.clear();
    }

    private static boolean zero(byte[] bytes) {
        for (byte b : bytes) if (b != 0) return false;
        return true;
    }
}
