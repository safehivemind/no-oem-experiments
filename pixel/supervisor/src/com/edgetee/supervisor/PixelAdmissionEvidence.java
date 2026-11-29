package com.edgetee.supervisor;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Stable hardware subject links a boot-scoped RAM peer key to fresh attestation. */
final class PixelAdmissionEvidence {
    private static final byte[] FRESH_DOMAIN =
            "No-OEM Pixel image attest v2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LINK_DOMAIN =
            "No-OEM Pixel node image peer link v2".getBytes(StandardCharsets.US_ASCII);

    static final class Bundle {
        final byte[] context;
        final byte[] requestAbi, sessionKeyHash;
        final byte[] nodePublicPoint, imagePublicPoint, peerPublicPoint;
        final byte[] nodeSignatureDer, imageSignatureDer, peerSignatureDer;
        final byte[][] nodeChainDer, imageChainDer;

        Bundle(byte[] context, byte[] encodedRequest, byte[] nodeKey, byte[] imageKey,
                       byte[] peerKey, byte[] nodeSignature, byte[] imageSignature,
                       byte[] peerSignature,
                       byte[][] nodeChain, byte[][] imageChain) {
            this.context = context.clone();
            this.requestAbi = encodedRequest.clone();
            this.nodePublicPoint = nodeKey.clone();
            this.imagePublicPoint = imageKey.clone();
            this.peerPublicPoint = peerKey.clone();
            this.sessionKeyHash = PixelProtocolV1.peerKeyHash(peerKey);
            this.nodeSignatureDer = nodeSignature.clone();
            this.imageSignatureDer = imageSignature.clone();
            this.peerSignatureDer = peerSignature.clone();
            this.nodeChainDer = copy(nodeChain);
            this.imageChainDer = copy(imageChain);
        }

        /** V2: version, request ABI, peer point, two DER chains, then three
         * DER signatures. Every variable field has a big-endian u16 length. */
        byte[] encodeProof() throws Exception {
            if (requestAbi.length != 448 || peerPublicPoint.length != 65
                    || peerPublicPoint[0] != 4 || nodeSignatureDer.length > 96
                    || imageSignatureDer.length > 96 || peerSignatureDer.length > 96)
                throw new SecurityException("admission signature too large");
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeByte(2);
            field(out, requestAbi);
            field(out, peerPublicPoint);
            chain(out, nodeChainDer);
            chain(out, imageChainDer);
            field(out, nodeSignatureDer);
            field(out, imageSignatureDer);
            field(out, peerSignatureDer);
            out.flush();
            if (bytes.size() > 32768) throw new SecurityException("admission proof too large");
            return bytes.toByteArray();
        }

        private static void chain(DataOutputStream out, byte[][] certs) throws Exception {
            if (certs.length < 2 || certs.length > 8)
                throw new SecurityException("wrong attestation chain length");
            out.writeByte(certs.length);
            for (byte[] cert : certs) field(out, cert);
        }

        private static void field(DataOutputStream out, byte[] value) throws Exception {
            if (value == null || value.length == 0 || value.length > 8192)
                throw new SecurityException("invalid admission proof field");
            out.writeShort(value.length);
            out.write(value);
        }

        private static byte[][] copy(byte[][] chain) {
            byte[][] result = new byte[chain.length][];
            for (int i = 0; i < chain.length; i++) result[i] = chain[i].clone();
            return result;
        }
    }

    private PixelAdmissionEvidence() { }

    /** Adapter comes only from the finalized Pixel category proof. */
    static Bundle create(LightClientBridge.VerifiedPixelAdapter verifiedAdapter,
                         DemoV1RequestCodec.Request request, long nowSeconds)
            throws Exception {
        if (verifiedAdapter == null) throw new SecurityException("verified adapter required");
        byte[] adapterAddress = verifiedAdapter.address();
        byte[] nodePoint = SupervisorService.admissionNodePublicPoint();
        byte[] peerPoint = ProcessPeerKey.publicPoint();
        byte[] requestAbi = DemoV1RequestCodec.encodeRequest(request);
        byte[] context = contextForPeerKey(request, nowSeconds,
                PixelProtocolV1.peerKeyHash(peerPoint));
        if (!Arrays.equals(context, DemoV1RequestCodec.contextHashFromEncoded(
                PixelProtocolV1.DEPLOYED_APPLICATION, requestAbi)))
            throw new SecurityException("request changed during admission");
        String alias = SupervisorService.mintFreshAdmissionImageKey(
                freshChallenge(context, adapterAddress, peerPoint));
        try {
            byte[] imagePoint = SupervisorService.admissionImagePublicPoint(alias);
            byte[] link = linkMessage(context, adapterAddress, nodePoint,
                    imagePoint, peerPoint, bootHash());
            return new Bundle(context, requestAbi, nodePoint, imagePoint, peerPoint,
                    SupervisorService.signWithAdmissionNodeKey(link),
                    SupervisorService.signWithAdmissionImageKey(alias, link),
                    ProcessPeerKey.signAdmissionLink(link),
                    SupervisorService.admissionNodeChainDer(),
                    SupervisorService.admissionImageChainDer(alias));
        } finally {
            SupervisorService.deleteAdmissionImageKey(alias);
        }
    }

    /** Testable request gate; no caller may supply a context or session-key hash. */
    static byte[] contextForPeerKey(DemoV1RequestCodec.Request request,
                                    long nowSeconds, byte[] actualKeyHash) {
        if (request == null || nowSeconds < 0 || request.validUntil <= nowSeconds
                || request.validUntil > nowSeconds + 60
                || request.epoch != PixelProtocolV1.EPOCH
                || !Arrays.equals(request.category, PixelProtocolV1.PIXEL_CATEGORY)
                || !Arrays.equals(request.sessionKeyHash, actualKeyHash)
                || request.nonce == null || request.nonce.signum() < 0
                || request.owner == null || request.owner.length != 20
                || request.memberSigner == null || request.memberSigner.length != 20
                || allZero(request.owner) || allZero(request.memberSigner))
            throw new SecurityException("invalid Pixel admission request");
        if (request.action == 0 || request.action == 1) {
            if (!zero(request.scope) || !zero(request.envelopeDigest)
                    || !isZero(request.keyX) || !isZero(request.keyY)
                    || !isZero(request.appKeyX) || !isZero(request.appKeyY))
                throw new SecurityException("join/claim contains scope-key fields");
        } else if (request.action == 2 || request.action == 3) {
            if (!zero(request.scope)
                    && !Arrays.equals(request.scope, PixelProtocolV1.PIXEL_CATEGORY))
                throw new SecurityException("scope is outside Pixel category");
            if (request.action == 2 && !zero(request.envelopeDigest))
                throw new SecurityException("bootstrap has an envelope digest");
            if (request.action == 3 && zero(request.envelopeDigest))
                throw new SecurityException("receipt lacks an envelope digest");
            if (isZero(request.keyX) || isZero(request.keyY)
                    || isZero(request.appKeyX) || isZero(request.appKeyY))
                throw new SecurityException("missing scope-key coordinates");
        } else {
            throw new SecurityException("unknown Pixel admission action");
        }
        return DemoV1RequestCodec.contextHash(PixelProtocolV1.DEPLOYED_APPLICATION, request);
    }

    static byte[] freshChallenge(byte[] context, byte[] adapterAddress, byte[] peerPoint) {
        bytes32(context); address(adapterAddress); point(peerPoint);
        return Keccak256.digest(join(FRESH_DOMAIN, chainId(),
                PixelProtocolV1.DEPLOYED_APPLICATION, adapterAddress, context, peerPoint));
    }

    static byte[] linkMessage(byte[] context, byte[] adapterAddress,
                              byte[] nodePoint, byte[] imagePoint, byte[] peerPoint,
                              byte[] bootHash) {
        bytes32(context); address(adapterAddress); bytes32(bootHash);
        point(nodePoint); point(imagePoint); point(peerPoint);
        return join(LINK_DOMAIN, chainId(), PixelProtocolV1.DEPLOYED_APPLICATION,
                adapterAddress, context, nodePoint, imagePoint, peerPoint, bootHash);
    }

    private static byte[] bootHash() throws Exception {
        String digest = SupervisorService.runningVbmetaDigest();
        if (digest.startsWith("0x")) digest = digest.substring(2);
        if (!digest.matches("[0-9a-fA-F]{64}"))
            throw new SecurityException("invalid running vbmeta digest");
        return PixelProtocolV1.hex(digest);
    }

    private static byte[] chainId() {
        return ByteBuffer.allocate(32).putLong(24, PixelProtocolV1.CHAIN_ID).array();
    }

    private static byte[] join(byte[]... fields) {
        int length = 0;
        for (byte[] field : fields) length += field.length;
        ByteBuffer out = ByteBuffer.allocate(length);
        for (byte[] field : fields) out.put(field);
        return out.array();
    }

    private static void bytes32(byte[] value) {
        if (value == null || value.length != 32)
            throw new IllegalArgumentException("bytes32 required");
    }

    private static void address(byte[] value) {
        if (value == null || value.length != 20 || allZero(value))
            throw new IllegalArgumentException("adapter address required");
    }

    private static void point(byte[] value) {
        if (value == null || value.length != 65 || value[0] != 4)
            throw new IllegalArgumentException("raw65 P-256 point required");
    }

    private static boolean isZero(BigInteger value) {
        return value != null && value.signum() == 0;
    }

    private static boolean zero(byte[] value) {
        if (value == null || value.length != 32) return false;
        return allZero(value);
    }

    private static boolean allZero(byte[] value) {
        for (byte b : value) if (b != 0) return false;
        return true;
    }
}
