// Adversary harness for the software MEE.
//
// The attacker has FULL control of the untrusted store (m->dram): read, modify,
// and replay any bytes. The engine's only trusted state is m->root + keys.
// We assert: correctness, confidentiality, tamper-detection, and anti-replay.
#include "mee.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long rng = 0x1234567;
static unsigned rnd(void) { rng = rng * 6364136223846793005UL + 1; return (unsigned)(rng >> 33); }

static int pass = 0, fail = 0;
#define CHECK(c, msg) do { if (c) { pass++; } else { fail++; printf("  FAIL: %s\n", msg); } } while (0)

typedef struct { int A, H; size_t BS; } cfg_t;

// A shadow plaintext model to check correctness against.
static void run_cfg(cfg_t c) {
    uint8_t kenc[16], kmac[16];
    for (int i = 0; i < 16; i++) { kenc[i] = (uint8_t)(i + 1); kmac[i] = (uint8_t)(0x40 + i); }
    mee_t m;
    if (mee_init(&m, c.A, c.H, c.BS, kenc, kmac) != 0) { printf("  init failed\n"); fail++; return; }
    printf("[A=%d H=%d BS=%zu  blocks=%llu  dram=%zuB]\n",
           c.A, c.H, c.BS, (unsigned long long)m.nblk, m.dram_len);

    uint8_t *shadow = calloc(m.nblk, c.BS);
    uint8_t *buf = malloc(c.BS);

    // 1. correctness: random writes, random reads round-trip.
    for (int it = 0; it < 2000; it++) {
        uint64_t b = rnd() % m.nblk;
        if (rnd() & 1) {
            for (size_t j = 0; j < c.BS; j++) shadow[b * c.BS + j] = (uint8_t)rnd();
            CHECK(mee_write(&m, b, shadow + b * c.BS) == 0, "write");
        } else {
            CHECK(mee_read(&m, b, buf) == 0 && memcmp(buf, shadow + b * c.BS, c.BS) == 0, "read==shadow");
        }
    }

    // 2. confidentiality: a known plaintext must not appear verbatim in dram.
    uint64_t b0 = rnd() % m.nblk;
    uint8_t pat[4096]; for (size_t j = 0; j < c.BS; j++) pat[j] = 0xAB;
    mee_write(&m, b0, pat);
    memcpy(shadow + b0 * c.BS, pat, c.BS);
    int leaked = 0;
    for (size_t i = 0; i + c.BS <= m.dram_len; i++)
        if (memcmp(m.dram + i, pat, c.BS) == 0) { leaked = 1; break; }
    CHECK(!leaked, "plaintext not present in untrusted store");

    // 3. tamper: flipping ANY byte of block b's stored image fails its next read.
    uint64_t b = rnd() % m.nblk;
    size_t spots[4];
    int ns = 0;
    spots[ns++] = m.off_data + b * c.BS + (rnd() % c.BS);     // ciphertext
    spots[ns++] = m.off_dmac + b * 16 + (rnd() % 16);         // data MAC
    if (m.H >= 2) {
        int L = 1 + (int)(rnd() % (m.H - 1));
        uint64_t nidx = b / m.powA[m.H - L];
        spots[ns++] = m.off_nctr[L] + nidx * m.A * 8 + (rnd() % (m.A * 8)); // node ctr
        spots[ns++] = m.off_nmac[L] + nidx * 16 + (rnd() % 16);            // node MAC
    }
    for (int s = 0; s < ns; s++) {
        uint8_t save = m.dram[spots[s]];
        m.dram[spots[s]] ^= 0x40;
        CHECK(mee_read(&m, b, buf) == -1, "tamper detected");
        m.dram[spots[s]] = save;                              // repair
        CHECK(mee_read(&m, b, buf) == 0, "read OK after repair");
    }

    // 4. anti-replay: snapshot a valid old image, advance it, then roll the
    //    untrusted store back. The trusted root advanced, so the replay fails —
    //    even though the old image was internally consistent.
    uint64_t rb = rnd() % m.nblk;
    uint8_t oldval[4096], newval[4096];
    for (size_t j = 0; j < c.BS; j++) oldval[j] = 0x11;
    mee_write(&m, rb, oldval);
    uint8_t *snap = malloc(m.dram_len);
    memcpy(snap, m.dram, m.dram_len);                         // S0: rb == oldval
    uint64_t root_snap[MEE_MAX_ARITY];
    memcpy(root_snap, m.root, sizeof(root_snap));

    for (size_t j = 0; j < c.BS; j++) newval[j] = 0x22;
    mee_write(&m, rb, newval);                                // S1: rb == newval, root advanced
    CHECK(mee_read(&m, rb, buf) == 0 && buf[0] == 0x22, "fresh value reads back");

    memcpy(m.dram, snap, m.dram_len);                         // attacker rolls DRAM back to S0
    CHECK(mee_read(&m, rb, buf) == -1, "REPLAY rejected (root anchor)");

    // sanity: the old image is NOT inherently broken — if the attacker could
    // also roll back the trusted root (which they cannot), it would verify.
    memcpy(m.root, root_snap, sizeof(root_snap));
    CHECK(mee_read(&m, rb, buf) == 0 && buf[0] == 0x11, "old image valid only with old root");
    memcpy(m.root, root_snap, sizeof(root_snap));             // (already)

    free(snap); free(shadow); free(buf);
    mee_free(&m);
}

int main(void) {
    cfg_t cfgs[] = {
        {2, 1, 64}, {2, 3, 64}, {4, 3, 32}, {8, 2, 128}, {2, 5, 16},
    };
    for (size_t i = 0; i < sizeof(cfgs) / sizeof(cfgs[0]); i++) run_cfg(cfgs[i]);
    printf("\n%d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
