#include "crypto.h"
#include <string.h>

static const uint8_t SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};

static const uint8_t RCON[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

void aes128_expand(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1) * 4, 4);
        if (i % 4 == 0) {
            uint8_t tmp = t[0];
            t[0] = SBOX[t[1]] ^ RCON[i / 4];
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[tmp];
        }
        for (int j = 0; j < 4; j++)
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
    }
}

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];          // SubBytes
        uint8_t t[16];                                           // ShiftRows
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                t[c * 4 + r] = s[((c + r) % 4) * 4 + r];
        memcpy(s, t, 16);
        if (round != 10) {                                       // MixColumns
            for (int c = 0; c < 4; c++) {
                uint8_t *col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                col[0] = (uint8_t)(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
                col[1] = (uint8_t)(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
                col[2] = (uint8_t)(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
                col[3] = (uint8_t)((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
            }
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i]; // AddRoundKey
    }
    memcpy(out, s, 16);
}

/* ARMv8 crypto-extension AES-128 block (userspace: NEON is freely usable). */
int g_aes_use_ce = 0;
#if defined(__aarch64__)
void aes128_encrypt_block_ce(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    __asm__ volatile(
        ".arch armv8-a+crypto\n"
        "ld1 {v0.16b}, [%[in]]\n"
        "mov x8, %[rk]\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n aesmc v0.16b, v0.16b\n"
        "ld1 {v1.16b}, [x8], #16\n aese v0.16b, v1.16b\n"
        "ld1 {v1.16b}, [x8]\n eor v0.16b, v0.16b, v1.16b\n"
        "st1 {v0.16b}, [%[out]]\n"
        : : [in] "r"(in), [out] "r"(out), [rk] "r"(rk)
        : "x8", "v0", "v1", "memory");
}
#else
void aes128_encrypt_block_ce(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    aes128_encrypt_block(rk, in, out);
}
#endif

static inline void aes_blk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    if (g_aes_use_ce) aes128_encrypt_block_ce(rk, in, out);
    else aes128_encrypt_block(rk, in, out);
}

#if defined(__aarch64__)
#include <arm_neon.h>
// AES round keys kept in NEON registers across the whole loop (compiler-managed).
__attribute__((target("crypto")))
static inline uint8x16_t aes_enc_ce(uint8x16_t s, const uint8x16_t k[11]) {
    s = vaesmcq_u8(vaeseq_u8(s, k[0]));
    s = vaesmcq_u8(vaeseq_u8(s, k[1]));
    s = vaesmcq_u8(vaeseq_u8(s, k[2]));
    s = vaesmcq_u8(vaeseq_u8(s, k[3]));
    s = vaesmcq_u8(vaeseq_u8(s, k[4]));
    s = vaesmcq_u8(vaeseq_u8(s, k[5]));
    s = vaesmcq_u8(vaeseq_u8(s, k[6]));
    s = vaesmcq_u8(vaeseq_u8(s, k[7]));
    s = vaesmcq_u8(vaeseq_u8(s, k[8]));
    s = vaeseq_u8(s, k[9]);
    return veorq_u8(s, k[10]);
}
__attribute__((target("crypto")))
static inline void aes_loadkeys(const uint8_t rk[176], uint8x16_t k[11]) {
    for (int i = 0; i < 11; i++) k[i] = vld1q_u8(rk + 16 * i);
}
#endif

static void shl1(const uint8_t in[16], uint8_t out[16]) {
    uint8_t carry = 0;
    for (int i = 15; i >= 0; i--) {
        uint8_t c = in[i] >> 7;
        out[i] = (uint8_t)((in[i] << 1) | carry);
        carry = c;
    }
}

void aes128_cmac_subkeys(const uint8_t rk[176], uint8_t K1[16], uint8_t K2[16]) {
    uint8_t L[16] = {0}, Z[16] = {0};
    aes_blk(rk, Z, L);
    shl1(L, K1); if (L[0] & 0x80) K1[15] ^= 0x87;
    shl1(K1, K2); if (K1[0] & 0x80) K2[15] ^= 0x87;
}

void aes128_cmac_rk(const uint8_t rk[176], const uint8_t K1[16], const uint8_t K2[16],
                    const uint8_t *msg, size_t len, uint8_t mac[16]) {
#if defined(__aarch64__)
    if (g_aes_use_ce) {
        uint8x16_t k[11]; aes_loadkeys(rk, k);
        size_t n = (len + 15) / 16, rem;
        int complete;
        if (n == 0) { n = 1; complete = 0; } else complete = (len % 16) == 0;
        uint8x16_t st = vdupq_n_u8(0);
        for (size_t i = 0; i < n - 1; i++)
            st = aes_enc_ce(veorq_u8(st, vld1q_u8(msg + i * 16)), k);
        uint8_t last[16];
        rem = len - (n - 1) * 16;
        memset(last, 0, 16); memcpy(last, msg + (n - 1) * 16, rem);
        if (complete) { for (int j = 0; j < 16; j++) last[j] ^= K1[j]; }
        else { last[rem] = 0x80; for (int j = 0; j < 16; j++) last[j] ^= K2[j]; }
        st = aes_enc_ce(veorq_u8(st, vld1q_u8(last)), k);
        vst1q_u8(mac, st);
        return;
    }
#endif
    size_t n = (len + 15) / 16;
    int complete;
    if (n == 0) { n = 1; complete = 0; }
    else complete = (len % 16) == 0;

    uint8_t x[16] = {0}, block[16];
    for (size_t i = 0; i < n - 1; i++) {
        for (int j = 0; j < 16; j++) x[j] ^= msg[i * 16 + j];
        aes_blk(rk, x, x);
    }
    size_t rem = len - (n - 1) * 16;
    memset(block, 0, 16);
    memcpy(block, msg + (n - 1) * 16, rem);
    if (complete) {
        for (int j = 0; j < 16; j++) block[j] ^= K1[j];
    } else {
        block[rem] = 0x80;
        for (int j = 0; j < 16; j++) block[j] ^= K2[j];
    }
    for (int j = 0; j < 16; j++) x[j] ^= block[j];
    aes_blk(rk, x, mac);
}

void aes128_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]) {
    uint8_t rk[176], K1[16], K2[16];
    aes128_expand(key, rk);
    aes128_cmac_subkeys(rk, K1, K2);
    aes128_cmac_rk(rk, K1, K2, msg, len, mac);
}

void aes128_ctr_rk(const uint8_t rk[176], const uint8_t iv[16],
                   const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t ctr[16], ks[16];
    memcpy(ctr, iv, 16);
    size_t off = 0;
#if defined(__aarch64__)
    if (g_aes_use_ce) {
        uint8x16_t k[11]; aes_loadkeys(rk, k);
        while (len - off >= 64) {                 // 4-way interleaved keystream
            uint8_t c4[64]; int b;
            for (b = 0; b < 4; b++) {
                memcpy(c4 + 16 * b, ctr, 16);
                for (int i = 15; i >= 0; i--) if (++ctr[i]) break;
            }
            uint8x16_t s0 = aes_enc_ce(vld1q_u8(c4), k);
            uint8x16_t s1 = aes_enc_ce(vld1q_u8(c4 + 16), k);
            uint8x16_t s2 = aes_enc_ce(vld1q_u8(c4 + 32), k);
            uint8x16_t s3 = aes_enc_ce(vld1q_u8(c4 + 48), k);
            vst1q_u8(out + off,      veorq_u8(s0, vld1q_u8(in + off)));
            vst1q_u8(out + off + 16, veorq_u8(s1, vld1q_u8(in + off + 16)));
            vst1q_u8(out + off + 32, veorq_u8(s2, vld1q_u8(in + off + 32)));
            vst1q_u8(out + off + 48, veorq_u8(s3, vld1q_u8(in + off + 48)));
            off += 64;
        }
        while (off < len) {
            vst1q_u8(ks, aes_enc_ce(vld1q_u8(ctr), k));
            size_t n = len - off < 16 ? len - off : 16;
            for (size_t j = 0; j < n; j++) out[off + j] = in[off + j] ^ ks[j];
            off += n;
            for (int i = 15; i >= 0; i--) if (++ctr[i]) break;
        }
        return;
    }
#endif
    while (off < len) {
        aes128_encrypt_block(rk, ctr, ks);
        size_t n = len - off < 16 ? len - off : 16;
        for (size_t j = 0; j < n; j++) out[off + j] = in[off + j] ^ ks[j];
        off += n;
        for (int i = 15; i >= 0; i--) if (++ctr[i]) break;      // ctr++
    }
}

void aes128_ctr_xcrypt(const uint8_t key[16], const uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t rk[176]; aes128_expand(key, rk);
    aes128_ctr_rk(rk, iv, in, out, len);
}
