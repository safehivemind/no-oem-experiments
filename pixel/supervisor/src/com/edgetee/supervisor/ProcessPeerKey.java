package com.edgetee.supervisor;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

/** The admitted peer private key lives only in this app process. */
final class ProcessPeerKey {
    private static KeyPair pair;
    private static byte[] admittedMember;

    private ProcessPeerKey() { }

    static synchronized void start() throws Exception {
        if (pair != null) return;
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        pair = generator.generateKeyPair();
        admittedMember = null;
    }

    static synchronized byte[] publicPoint() throws Exception {
        start();
        return PixelProtocolV1.p256PublicPoint(pair.getPublic());
    }

    static synchronized byte[] sessionKeyHash() throws Exception {
        return PixelProtocolV1.peerKeyHash(publicPoint());
    }

    /** Only the context-bound admission builder calls this before enrollment. */
    static synchronized byte[] signAdmissionLink(byte[] link) throws Exception {
        start();
        return sign(pair.getPrivate(), link);
    }

    /** Called only after the current key hash and member are proven in finalized DemoV1 state. */
    static synchronized void markAdmitted(byte[] member, byte[] provenHash) throws Exception {
        if (member == null || member.length != 32
                || !Arrays.equals(sessionKeyHash(), provenHash))
            throw new SecurityException("wrong process peer-key admission");
        admittedMember = member.clone();
    }

    static synchronized byte[] admittedPublicPoint(byte[] member) throws Exception {
        requireAdmitted(member);
        return publicPoint();
    }

    static synchronized byte[] admittedMember() {
        if (pair == null || admittedMember == null)
            throw new SecurityException("process peer key needs fresh finalized admission");
        return admittedMember.clone();
    }

    static synchronized byte[] signTranscript(byte[] member,
            PixelProtocolV1.Transcript transcript) throws Exception {
        requireAdmitted(member);
        if (!Arrays.equals(transcript.senderMember, member))
            throw new SecurityException("process peer key is not transcript sender");
        return PixelProtocolV1.rawLowS(sign(pair.getPrivate(),
                PixelProtocolV1.encode(transcript)));
    }

    static synchronized byte[] signAcceptance(PeerTranscriptGate.Decision decision)
            throws Exception {
        if (decision == null) throw new SecurityException("accepted decision required");
        requireAdmitted(decision.recipientMember());
        return PixelProtocolV1.rawLowS(sign(pair.getPrivate(),
                decision.acceptanceBytes()));
    }

    static synchronized byte[] signAcceptedTranscript(PeerTranscriptGate.Decision decision,
            PixelProtocolV1.Transcript transcript) throws Exception {
        if (decision == null || transcript == null
                || !Arrays.equals(decision.transcriptHash(),
                        PixelProtocolV1.transcriptHash(transcript)))
            throw new SecurityException("accepted transcript required");
        requireAdmitted(decision.recipientMember());
        if (!Arrays.equals(transcript.recipientMember, decision.recipientMember()))
            throw new SecurityException("process peer key is not transcript recipient");
        return PixelProtocolV1.rawLowS(sign(pair.getPrivate(),
                PixelProtocolV1.encode(transcript)));
    }

    static synchronized byte[] signParcelReceipt(byte[] senderMember,
            byte[] transcriptWire, byte[] envelope,
            byte[] acceptanceSignature) throws Exception {
        requireAdmitted(senderMember);
        PixelProtocolV1.Transcript transcript = PixelProtocolV1.decode(transcriptWire);
        if (!Arrays.equals(transcript.senderMember, senderMember))
            throw new SecurityException("process peer key is not parcel donor");
        return PixelProtocolV1.rawLowS(sign(pair.getPrivate(),
                ParcelReceiptV1.preimage(transcriptWire, envelope,
                        acceptanceSignature)));
    }

    private static void requireAdmitted(byte[] member) {
        if (pair == null || admittedMember == null || member == null
                || !Arrays.equals(admittedMember, member))
            throw new SecurityException("process peer key needs fresh finalized admission");
    }

    private static byte[] sign(PrivateKey key, byte[] message) throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(message);
        return signer.sign();
    }
}
