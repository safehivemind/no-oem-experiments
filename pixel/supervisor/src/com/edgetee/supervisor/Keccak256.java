package com.edgetee.supervisor;

/** Ethereum Keccak-256 (legacy Keccak padding, not SHA3-256). */
final class Keccak256 {
    private static final int[] ROT = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20,
        3, 10, 43, 25, 39, 41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    };
    private static final long[] RC = {
        0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL,
        0x8000000080008000L, 0x000000000000808bL, 0x0000000080000001L,
        0x8000000080008081L, 0x8000000000008009L, 0x000000000000008aL,
        0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
        0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L,
        0x8000000000008003L, 0x8000000000008002L, 0x8000000000000080L,
        0x000000000000800aL, 0x800000008000000aL, 0x8000000080008081L,
        0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L
    };

    private Keccak256() { }

    static byte[] digest(byte[] data) {
        if (data == null) throw new IllegalArgumentException("null Keccak input");
        long[] state = new long[25];
        int offset = 0;
        while (data.length - offset >= 136) {
            absorb(state, data, offset, 136);
            permute(state);
            offset += 136;
        }
        byte[] last = new byte[136];
        System.arraycopy(data, offset, last, 0, data.length - offset);
        last[data.length - offset] = 0x01;
        last[135] |= (byte) 0x80;
        absorb(state, last, 0, 136);
        permute(state);
        byte[] out = new byte[32];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) (state[i / 8] >>> (8 * (i % 8)));
        return out;
    }

    private static void absorb(long[] state, byte[] block, int offset, int length) {
        for (int i = 0; i < length; i++)
            state[i / 8] ^= (block[offset + i] & 255L) << (8 * (i % 8));
    }

    private static void permute(long[] a) {
        long[] b = new long[25], c = new long[5], d = new long[5];
        for (long round : RC) {
            for (int x = 0; x < 5; x++)
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            for (int x = 0; x < 5; x++)
                d[x] = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
            for (int y = 0; y < 5; y++)
                for (int x = 0; x < 5; x++) {
                    int i = x + 5 * y;
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = Long.rotateLeft(a[i] ^ d[x], ROT[i]);
                }
            for (int y = 0; y < 5; y++)
                for (int x = 0; x < 5; x++)
                    a[x + 5 * y] = b[x + 5 * y]
                            ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            a[0] ^= round;
        }
    }
}
