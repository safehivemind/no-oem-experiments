package com.edgetee.supervisor;

import java.security.MessageDigest;

/** CIDv1/raw/sha2-256 over exact single-block bytes, independent of pinning. */
public final class ContentId {
    private static final char[] BASE32 = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();

    private ContentId() { }

    public static String rawCid(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        byte[] cid = new byte[4 + digest.length];
        cid[0] = 0x01; // CIDv1
        cid[1] = 0x55; // raw codec
        cid[2] = 0x12; // sha2-256
        cid[3] = 0x20; // 32-byte digest
        System.arraycopy(digest, 0, cid, 4, digest.length);
        StringBuilder out = new StringBuilder("b"); // base32 multibase
        int value = 0, bits = 0;
        for (byte b : cid) {
            value = (value << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(BASE32[(value >>> bits) & 31]);
            }
        }
        if (bits > 0) out.append(BASE32[(value << (5 - bits)) & 31]);
        return out.toString();
    }
}
