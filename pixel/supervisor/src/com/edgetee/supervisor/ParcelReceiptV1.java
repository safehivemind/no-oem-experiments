package com.edgetee.supervisor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Frozen 126-byte donor receipt; admission of the signing key is separate. */
public final class ParcelReceiptV1 {
    private static final byte[] DOMAIN =
            "No-OEM donor parcel receipt v1".getBytes(StandardCharsets.US_ASCII);
    private ParcelReceiptV1() { }

    public static byte[] preimage(byte[] transcriptWire, byte[] envelope,
                                  byte[] acceptanceSignature) throws Exception {
        PixelProtocolV1.Transcript transcript = PixelProtocolV1.decode(transcriptWire);
        if (transcript.action != 2 || envelope == null || envelope.length != 60
                || acceptanceSignature == null || acceptanceSignature.length < 8
                || acceptanceSignature.length > 80)
            throw new IllegalArgumentException("exact action-2 parcel receipt required");
        byte[] canonical = PixelProtocolV1.encode(transcript);
        byte[] out = new byte[126];
        if (DOMAIN.length != 30) throw new IllegalStateException("parcel domain width");
        System.arraycopy(DOMAIN, 0, out, 0, 30);
        System.arraycopy(sha256(canonical), 0, out, 30, 32);
        System.arraycopy(sha256(envelope), 0, out, 62, 32);
        System.arraycopy(sha256(acceptanceSignature), 0, out, 94, 32);
        return out;
    }

    static boolean verifyDonor(byte[] transcriptWire, byte[] envelope,
                               byte[] acceptanceSignature, byte[] parcelSignature,
                               byte[] admittedDonorKey) throws Exception {
        byte[] message = preimage(transcriptWire, envelope, acceptanceSignature);
        if (admittedDonorKey == null) throw new SecurityException("donor key required");
        if (admittedDonorKey.length == 33)
            return PixelProtocolV1.verifyK1Signature(message,
                    PixelProtocolV1.expandK1Point(admittedDonorKey),
                    parcelSignature, false);
        if (admittedDonorKey.length == 65)
            return PixelProtocolV1.isLowSP256Raw(parcelSignature)
                    && PixelProtocolV1.verifyP256Signature(message, admittedDonorKey,
                            parcelSignature, true);
        throw new SecurityException("unknown donor key profile");
    }

    private static byte[] sha256(byte[] value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value);
    }
}
