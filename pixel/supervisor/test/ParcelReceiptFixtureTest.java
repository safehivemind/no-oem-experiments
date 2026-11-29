package com.edgetee.supervisor;

import java.util.Arrays;

/** Cross-language frozen fixture and focused tamper checks. */
public final class ParcelReceiptFixtureTest {
    private static byte[] hex(String value) {
        return PixelProtocolV1.hex(value.substring(2));
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static boolean verifies(byte[] t, byte[] e, byte[] a, byte[] s, byte[] k) {
        try { return ParcelReceiptV1.verifyDonor(t, e, a, s, k); }
        catch (Exception rejected) { return false; }
    }

    public static void main(String[] args) throws Exception {
        byte[] transcript = hex(args[0]), envelope = hex(args[1]);
        byte[] acceptance = hex(args[2]), signature = hex(args[3]);
        byte[] donorKey = hex(args[4]), expected = hex(args[5]);
        check(Arrays.equals(ParcelReceiptV1.preimage(transcript, envelope, acceptance),
                expected), "shared preimage differs");
        check(verifies(transcript, envelope, acceptance, signature, donorKey),
                "shared donor signature invalid");
        byte[] altered = envelope.clone(); altered[0] ^= 1;
        check(!verifies(transcript, altered, acceptance, signature, donorKey),
                "altered envelope accepted");
        altered = acceptance.clone(); altered[0] ^= 1;
        check(!verifies(transcript, envelope, altered, signature, donorKey),
                "altered acceptance accepted");
        altered = transcript.clone(); altered[100] ^= 1;
        check(!verifies(altered, envelope, acceptance, signature, donorKey),
                "altered transcript accepted");
        altered = donorKey.clone(); altered[altered.length - 1] ^= 1;
        check(!verifies(transcript, envelope, acceptance, signature, altered),
                "altered donor key accepted");
        if (donorKey.length == 65) {
            check(!verifies(transcript, envelope, acceptance,
                    Arrays.copyOfRange(signature, 0, 63), donorKey),
                    "non-raw P256 signature accepted");
            byte[] highS = signature.clone();
            byte[] order = hex("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
            java.math.BigInteger n = new java.math.BigInteger(1, order);
            java.math.BigInteger s = new java.math.BigInteger(1,
                    Arrays.copyOfRange(signature, 32, 64));
            byte[] high = n.subtract(s).toByteArray();
            Arrays.fill(highS, 32, 64, (byte) 0);
            System.arraycopy(high, Math.max(0, high.length - 32), highS,
                    64 - Math.min(32, high.length), Math.min(32, high.length));
            check(!verifies(transcript, envelope, acceptance, highS, donorKey),
                    "high-S P256 signature accepted");
        } else {
            check(!verifies(transcript, envelope, acceptance,
                    Arrays.copyOfRange(signature, 0, 64), donorKey),
                    "non-DER K1 signature accepted");
        }
        ExactParcelCache cache = new ExactParcelCache();
        cache.put(transcript, acceptance, envelope);
        check(Arrays.equals(cache.get(transcript, acceptance), envelope),
                "exact duplicate cache miss");
        boolean rejected = false;
        altered = acceptance.clone(); altered[0] ^= 1;
        try { cache.get(transcript, altered); }
        catch (SecurityException expectedFailure) { rejected = true; }
        check(rejected, "changed duplicate accepted");
        ProcessPeerKey.start();
        byte[] ownMember = PixelProtocolV1.decode(transcript).senderMember;
        ProcessPeerKey.markAdmitted(ownMember, ProcessPeerKey.sessionKeyHash());
        byte[] ownSignature = ProcessPeerKey.signParcelReceipt(ownMember,
                transcript, envelope, acceptance);
        check(ownSignature.length == 64 && ParcelReceiptV1.verifyDonor(
                transcript, envelope, acceptance, ownSignature,
                ProcessPeerKey.publicPoint()), "process donor signature invalid");
        rejected = false;
        altered = ownMember.clone(); altered[0] ^= 1;
        try { ProcessPeerKey.signParcelReceipt(altered, transcript, envelope, acceptance); }
        catch (SecurityException expectedFailure) { rejected = true; }
        check(rejected, "unadmitted donor signed parcel");
        System.out.println("parcel receipt fixture passed");
    }
}
