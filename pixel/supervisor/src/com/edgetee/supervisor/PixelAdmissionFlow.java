package com.edgetee.supervisor;

import android.content.Context;
import java.io.File;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Exports a phone-produced DemoV1 request/proof for the owner's transaction relay. */
final class PixelAdmissionFlow {
    private static final Map<String, PendingSeed> pendingBootstrap = new HashMap<>();
    private static final class PendingSeed {
        final byte[] scope, seed;
        PendingSeed(byte[] scope, byte[] seed) {
            this.scope = scope.clone(); this.seed = seed.clone();
        }
    }
    private PixelAdmissionFlow() { }

    static final class Prepared {
        final File file;
        final byte[] context, peerPoint;
        final long validUntil;

        Prepared(File file, PixelAdmissionEvidence.Bundle bundle, long validUntil) {
            this.file = file;
            this.context = bundle.context.clone();
            this.peerPoint = bundle.peerPublicPoint.clone();
            this.validUntil = validUntil;
        }
    }

    static Prepared prepare(Context context, String ownerHex, String signerHex,
                            String nonceText, int action) throws Exception {
        if (context == null || (action != 0 && action != 1))
            throw new IllegalArgumentException("Join or Claim required");
        byte[] owner = address(ownerHex);
        byte[] signer = address(signerHex);
        BigInteger nonce = nonce(nonceText);
        LightClientBridge.VerifiedPixelAdapter adapter =
                LightClientBridge.verifiedPixelAdapter(context);
        long now = System.currentTimeMillis() / 1000L;
        if (now <= 0 || now > Long.MAX_VALUE - 60)
            throw new SecurityException("invalid device time for admission");
        DemoV1RequestCodec.Request request = new DemoV1RequestCodec.Request();
        request.action = action;
        request.category = PixelProtocolV1.PIXEL_CATEGORY.clone();
        request.owner = owner;
        request.memberSigner = signer;
        request.sessionKeyHash = ProcessPeerKey.sessionKeyHash();
        request.nonce = nonce;
        request.validUntil = now + 60;
        request.scope = new byte[32];
        request.epoch = PixelProtocolV1.EPOCH;
        request.keyX = BigInteger.ZERO;
        request.keyY = BigInteger.ZERO;
        request.appKeyX = BigInteger.ZERO;
        request.appKeyY = BigInteger.ZERO;
        request.envelopeDigest = new byte[32];
        PixelAdmissionEvidence.Bundle bundle = PixelAdmissionEvidence.create(
                adapter, request, now);
        if (System.currentTimeMillis() / 1000L >= request.validUntil)
            throw new SecurityException("admission proof expired during StrongBox mint");
        return export(context, request, bundle, null, null);
    }

    /** Build contract-ready Bootstrap/Receipt evidence from a RAM seed. */
    static Prepared prepareScope(Context context, String ownerHex, String signerHex,
                                 String nonceText, int action, byte[] scope) throws Exception {
        if (context == null || (action != 2 && action != 3) || scope == null
                || scope.length != 32 || (!zero(scope)
                    && !Arrays.equals(scope, PixelProtocolV1.PIXEL_CATEGORY)))
            throw new IllegalArgumentException("Pixel Bootstrap/Receipt scope required");
        LightClientBridge.VerifiedPixelAdapter adapter =
                LightClientBridge.verifiedPixelAdapter(context);
        if (zero(scope) && !adapter.overallEligible())
            throw new SecurityException("Pixel category is not overall eligible");
        SupervisorService.confirmProcessPeerAdmission(context);
        byte[] seed;
        if (action == 2) {
            seed = new byte[32];
            SecureRandom random = new SecureRandom();
            do { random.nextBytes(seed); } while (zero(seed));
        } else {
            seed = ProcessScopeSeeds.seedForTransfer(context, scope);
        }
        try {
            PrivateKey custody = PixelProtocolV1.deriveScopeKey(seed,
                    PixelProtocolV1.DEPLOYED_APPLICATION, scope, "custody");
            PrivateKey application = PixelProtocolV1.deriveScopeKey(seed,
                    PixelProtocolV1.DEPLOYED_APPLICATION, scope, "application");
            byte[] custodyPoint = PixelProtocolV1.scopePublicPoint(custody);
            byte[] applicationPoint = PixelProtocolV1.scopePublicPoint(application);
            long now = System.currentTimeMillis() / 1000L;
            if (now <= 0 || now > Long.MAX_VALUE - 60)
                throw new SecurityException("invalid device time for scope request");
            DemoV1RequestCodec.Request request = new DemoV1RequestCodec.Request();
            request.action = action;
            request.category = PixelProtocolV1.PIXEL_CATEGORY.clone();
            request.owner = address(ownerHex);
            request.memberSigner = address(signerHex);
            request.sessionKeyHash = ProcessPeerKey.sessionKeyHash();
            request.nonce = nonce(nonceText);
            request.validUntil = now + 60;
            request.scope = scope.clone();
            request.epoch = PixelProtocolV1.EPOCH;
            request.keyX = new BigInteger(1, Arrays.copyOfRange(custodyPoint, 1, 33));
            request.keyY = new BigInteger(1, Arrays.copyOfRange(custodyPoint, 33, 65));
            request.appKeyX = new BigInteger(1, Arrays.copyOfRange(applicationPoint, 1, 33));
            request.appKeyY = new BigInteger(1, Arrays.copyOfRange(applicationPoint, 33, 65));
            request.envelopeDigest = action == 2 ? new byte[32]
                    : ProcessScopeSeeds.acceptedEnvelopeDigest(scope);
            PixelAdmissionEvidence.Bundle bundle = PixelAdmissionEvidence.create(
                    adapter, request, now);
            byte[] groupSignature = PixelProtocolV1.signCustodyContext(custody,
                    bundle.context);
            byte[] appSignature = PixelProtocolV1.signPossession(application,
                    bundle.context, PixelProtocolV1.DEPLOYED_APPLICATION, scope);
            if (System.currentTimeMillis() / 1000L >= request.validUntil)
                throw new SecurityException("scope proof expired during StrongBox mint");
            Prepared result = export(context, request, bundle,
                    groupSignature, appSignature);
            if (action == 2) {
                synchronized (pendingBootstrap) {
                    if (pendingBootstrap.size() >= 16)
                        throw new SecurityException("too many unconfirmed bootstraps");
                    pendingBootstrap.put(PixelProtocolV1.toHex(bundle.context),
                            new PendingSeed(scope, seed));
                }
            }
            return result;
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /** Adopt only after the finalized scope commitments match the generated seed. */
    static void confirmBootstrap(Context context, byte[] scope, byte[] requestContext)
            throws Exception {
        if (requestContext == null || requestContext.length != 32)
            throw new SecurityException("bootstrap context required");
        String key = PixelProtocolV1.toHex(requestContext);
        PendingSeed pending;
        synchronized (pendingBootstrap) { pending = pendingBootstrap.get(key); }
        if (pending == null) throw new SecurityException("bootstrap seed lost after restart");
        if (!Arrays.equals(scope, pending.scope))
            throw new SecurityException("bootstrap scope differs from request");
        // A temporary proof/RPC failure must leave the RAM seed available for
        // retry after the already-finalized successful transaction.
        synchronized (pendingBootstrap) {
            if (pendingBootstrap.get(key) != pending)
                throw new SecurityException("bootstrap confirmation raced");
            ProcessScopeSeeds.receive(context, scope, pending.seed);
            pendingBootstrap.remove(key);
            Arrays.fill(pending.seed, (byte) 0);
        }
    }

    private static Prepared export(Context context, DemoV1RequestCodec.Request request,
                                   PixelAdmissionEvidence.Bundle bundle,
                                   byte[] groupSignature, byte[] appSignature)
            throws Exception {
        byte[] proof = bundle.encodeProof();
        File directory = context.getExternalFilesDir(null);
        if (directory == null) throw new SecurityException("admission export directory absent");
        String prefix = "pixel-admission-v2-" + PixelProtocolV1.toHex(bundle.context);
        File destination = new File(directory, prefix + ".json");
        if (destination.exists()) throw new SecurityException("admission context already exported");
        File temporary = new File(directory, prefix + ".tmp");
        String json = "{\n"
                + "  \"version\": 2,\n"
                + "  \"application\": \"0x" + PixelProtocolV1.toHex(
                        PixelProtocolV1.DEPLOYED_APPLICATION) + "\",\n"
                + "  \"context\": \"0x" + PixelProtocolV1.toHex(bundle.context) + "\",\n"
                + "  \"request_abi\": \"0x" + PixelProtocolV1.toHex(bundle.requestAbi) + "\",\n"
                + "  \"proof\": \"0x" + PixelProtocolV1.toHex(proof) + "\",\n"
                + "  \"peer_point\": \"0x" + PixelProtocolV1.toHex(bundle.peerPublicPoint) + "\",\n"
                + "  \"session_key_hash\": \"0x" + PixelProtocolV1.toHex(bundle.sessionKeyHash)
                        + "\",\n"
                + "  \"node_point\": \"0x" + PixelProtocolV1.toHex(bundle.nodePublicPoint)
                        + "\",\n"
                + "  \"action\": " + request.action + ",\n"
                + "  \"owner\": \"0x" + PixelProtocolV1.toHex(request.owner) + "\",\n"
                + "  \"member_signer\": \"0x" + PixelProtocolV1.toHex(
                        request.memberSigner) + "\",\n"
                + "  \"nonce\": \"" + request.nonce.toString() + "\",\n"
                + "  \"valid_until\": " + request.validUntil + ",\n"
                + "  \"scope\": \"0x" + PixelProtocolV1.toHex(request.scope) + "\",\n"
                + "  \"envelope_digest\": \"0x" + PixelProtocolV1.toHex(
                        request.envelopeDigest) + "\",\n"
                + "  \"group_signature\": \"0x" + PixelProtocolV1.toHex(
                        groupSignature == null ? new byte[0] : groupSignature) + "\",\n"
                + "  \"app_signature\": \"0x" + PixelProtocolV1.toHex(
                        appSignature == null ? new byte[0] : appSignature) + "\"\n"
                + "}\n";
        try (FileOutputStream out = new FileOutputStream(temporary)) {
            out.write(json.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        if (!temporary.renameTo(destination)) {
            temporary.delete();
            throw new SecurityException("admission export rename failed");
        }
        return new Prepared(destination, bundle, request.validUntil);
    }

    private static boolean zero(byte[] value) {
        for (byte b : value) if (b != 0) return false;
        return true;
    }

    private static byte[] address(String value) {
        if (value == null || !value.matches("0x[0-9a-fA-F]{40}"))
            throw new IllegalArgumentException("owner and signer must be Ethereum addresses");
        byte[] address = PixelProtocolV1.hex(value.substring(2));
        for (byte b : address) if (b != 0) return address;
        throw new IllegalArgumentException("zero Ethereum address");
    }

    private static BigInteger nonce(String value) {
        if (value == null || !value.matches("(0x[0-9a-fA-F]+|[0-9]+)"))
            throw new IllegalArgumentException("nonce must be a uint256");
        BigInteger number = value.startsWith("0x")
                ? new BigInteger(value.substring(2), 16) : new BigInteger(value);
        if (number.signum() < 0 || number.bitLength() > 256)
            throw new IllegalArgumentException("nonce outside uint256");
        return number;
    }
}
