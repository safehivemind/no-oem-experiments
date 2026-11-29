package com.edgetee.supervisor;

import java.math.BigInteger;
import java.util.Arrays;

/** Pure request-gate checks; no Android keystore or attestation mock. */
public final class PixelAdmissionEvidenceTest {
    private static final long NOW = 1_800_000_000L;

    private static DemoV1RequestCodec.Request join(byte[] keyHash) {
        DemoV1RequestCodec.Request r = new DemoV1RequestCodec.Request();
        r.action = 0;
        r.category = PixelProtocolV1.PIXEL_CATEGORY.clone();
        r.owner = new byte[20]; r.owner[19] = 1;
        r.memberSigner = new byte[20]; r.memberSigner[19] = 2;
        r.sessionKeyHash = keyHash.clone();
        r.nonce = BigInteger.ZERO;
        r.validUntil = NOW + 30;
        r.scope = new byte[32];
        r.epoch = 1;
        r.keyX = BigInteger.ZERO; r.keyY = BigInteger.ZERO;
        r.appKeyX = BigInteger.ZERO; r.appKeyY = BigInteger.ZERO;
        r.envelopeDigest = new byte[32];
        return r;
    }

    private static void reject(DemoV1RequestCodec.Request r, byte[] keyHash) {
        try {
            PixelAdmissionEvidence.contextForPeerKey(r, NOW, keyHash);
            throw new AssertionError("unsafe request accepted");
        } catch (SecurityException expected) { }
    }

    public static void main(String[] args) {
        byte[] keyHash = new byte[32]; keyHash[31] = 7;
        DemoV1RequestCodec.Request valid = join(keyHash);
        byte[] context = PixelAdmissionEvidence.contextForPeerKey(valid, NOW, keyHash);
        if (context.length != 32 || !Arrays.equals(context,
                DemoV1RequestCodec.contextHash(PixelProtocolV1.DEPLOYED_APPLICATION, valid)))
            throw new AssertionError("wrong deployed context");
        if (DemoV1RequestCodec.encodeRequest(valid).length != 448
                || !Arrays.equals(context, DemoV1RequestCodec.contextHashFromEncoded(
                        PixelProtocolV1.DEPLOYED_APPLICATION,
                        DemoV1RequestCodec.encodeRequest(valid))))
            throw new AssertionError("wrong complete request encoding");
        valid.sessionKeyHash[31] ^= 1; reject(valid, keyHash);
        valid = join(keyHash); valid.validUntil = NOW + 61; reject(valid, keyHash);
        valid = join(keyHash); valid.category[0] ^= 1; reject(valid, keyHash);
        valid = join(keyHash); valid.keyX = BigInteger.ONE; reject(valid, keyHash);
        valid = join(keyHash); valid.action = 3; reject(valid, keyHash);
        byte[] adapter = new byte[20]; adapter[19] = 3;
        byte[] point = new byte[65]; point[0] = 4;
        byte[] challenge = PixelAdmissionEvidence.freshChallenge(context, adapter, point);
        byte[] second = PixelAdmissionEvidence.freshChallenge(context, adapter, point);
        if (challenge.length != 32 || !Arrays.equals(challenge, second))
            throw new AssertionError("fresh certificate challenge changed");
        adapter[19] ^= 1;
        if (Arrays.equals(challenge, PixelAdmissionEvidence.freshChallenge(context, adapter, point)))
            throw new AssertionError("challenge is not adapter-bound");
        adapter[19] ^= 1;
        point[64] ^= 1;
        if (Arrays.equals(challenge, PixelAdmissionEvidence.freshChallenge(context, adapter, point)))
            throw new AssertionError("challenge is not peer-key-bound");
        point[64] ^= 1;
        try {
            PixelAdmissionEvidence.Bundle bundle = new PixelAdmissionEvidence.Bundle(
                    context, new byte[448], point, point, point,
                    new byte[] {0x30, 1, 1}, new byte[] {0x30, 1, 2},
                    new byte[] {0x30, 1, 3},
                    new byte[][] {{0x30, 2, 1, 1}, {0x30, 2, 1, 1}},
                    new byte[][] {{0x30, 2, 1, 2}, {0x30, 2, 1, 3}});
            byte[] wire = bundle.encodeProof();
            if (wire.length != 1 + 2 + 448 + 2 + 65 + 1 + 2 * 6 + 1 + 2 * 6 + 3 * 5
                    || wire[0] != 2 || wire[1] != 1 || wire[2] != (byte) 0xc0
                    || wire[451] != 0 || wire[452] != 65 || wire[453] != 4
                    || wire[wire.length - 1] != 3)
                throw new AssertionError("Pixel proof encoding differs from Solidity vector");
            if (!Arrays.equals(java.security.MessageDigest.getInstance("SHA-256").digest(wire),
                    PixelProtocolV1.hex("12a285b5e100c90ea5c15cd0a525939cad1311256dd174c185d8d4457e7ada86")))
                throw new AssertionError("Pixel proof v2 wire differs from independent vector");
        } catch (Exception e) {
            throw new AssertionError("Pixel proof encoding failed", e);
        }
        System.out.println("PASS Pixel admission request, fresh challenge and proof encoding");
    }
}
