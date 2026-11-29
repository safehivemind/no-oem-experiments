package com.edgetee.supervisor;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/** The donor verifies the exact recipient acceptance, not an arbitrary signature. */
public final class PeerReleaseSignatureTest {
    private static byte[] fill(int count, int value) {
        byte[] out = new byte[count];
        java.util.Arrays.fill(out, (byte) value);
        return out;
    }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair recipient = generator.generateKeyPair();
        PixelProtocolV1.Transcript t = new PixelProtocolV1.Transcript();
        t.chainId = PixelProtocolV1.CHAIN_ID;
        t.application = PixelProtocolV1.DEPLOYED_APPLICATION.clone();
        t.runId = PixelProtocolV1.DEPLOYED_RUN_ID.clone();
        t.senderMember = fill(32, 1); t.recipientMember = fill(32, 2);
        t.senderCategory = PixelProtocolV1.PIXEL_CATEGORY.clone();
        t.recipientCategory = PixelProtocolV1.PIXEL_CATEGORY.clone();
        t.senderChallenge = fill(32, 3); t.recipientChallenge = fill(32, 4);
        t.senderEphemeral = PixelProtocolV1.p256PublicPoint(generator.generateKeyPair().getPublic());
        t.recipientEphemeral = PixelProtocolV1.p256PublicPoint(generator.generateKeyPair().getPublic());
        t.policyBlockHash = fill(32, 5); t.policyBlockNumber = 11761596;
        t.scope = PixelProtocolV1.PIXEL_CATEGORY.clone();
        t.epoch = 1; t.expiry = 1900000000; t.action = 2;
        byte[] senderSignature = fill(64, 6);
        byte[] acceptance = PeerTranscriptGate.recipientAcceptanceBytes(t, senderSignature);
        if (acceptance.length != 121) throw new AssertionError("wrong receipt width");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(recipient.getPrivate()); signer.update(acceptance);
        byte[] signature = PixelProtocolV1.rawLowS(signer.sign());
        byte[] point = PixelProtocolV1.p256PublicPoint(recipient.getPublic());
        if (!PixelProtocolV1.verifyP256Signature(acceptance, point, signature, true))
            throw new AssertionError("recipient receipt rejected");
        senderSignature[0] ^= 1;
        if (PixelProtocolV1.verifyP256Signature(
                PeerTranscriptGate.recipientAcceptanceBytes(t, senderSignature),
                point, signature, true))
            throw new AssertionError("changed sender signature reused receipt");
        byte[] k1Message = PixelProtocolV1.hex(
                "4e6f2d4f454d207065657220616363657074616e6365207631"
                + "b42525b10cff7c08915c3ca3379e4c114d9ef54c8a5787ba7496f5a632d1f581"
                + "4444444444444444444444444444444444444444444444444444444444444444"
                + "d6815355e84742c74992f81e71a881772b59ded27e9da534451934ee72430763");
        byte[] k1Point = PixelProtocolV1.expandK1Point(PixelProtocolV1.hex(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
        byte[] k1Signature = PixelProtocolV1.hex(
                "3046022100c54b0831855d85c6455df0417d4a694880416bcd2c53e55618862e42f1f107dd"
                + "02210082f5711ed01adee1cce43d78d32c73e62416435b5c0e638676a11f415a929a22");
        if (!PixelProtocolV1.verifyK1Signature(k1Message, k1Point, k1Signature, false))
            throw new AssertionError("dstack receipt signature rejected");
        k1Message[30] ^= 1;
        if (PixelProtocolV1.verifyK1Signature(k1Message, k1Point, k1Signature, false))
            throw new AssertionError("changed dstack receipt accepted");
        System.out.println("PASS P-256 and secp256k1 recipient receipts; tampering rejected");
    }
}
