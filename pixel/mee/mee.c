#include "mee.h"
#include "crypto.h"
#include <stdlib.h>
#include <string.h>

// ---- layout helpers ----
static size_t nodes_at(const mee_t *m, int L) { return (size_t)m->powA[L]; } // A^L

// counters of a node = A * uint64; node MAC = 16 bytes.
static uint64_t *node_ctrs(mee_t *m, int L, uint64_t nidx) {
    return (uint64_t *)(m->dram + m->off_nctr[L] + nidx * m->A * 8);
}
static uint8_t *node_mac(mee_t *m, int L, uint64_t nidx) {
    return m->dram + m->off_nmac[L] + nidx * 16;
}
static uint8_t *data_ct(mee_t *m, uint64_t idx)  { return m->dram + m->off_data + idx * m->BS; }
static uint8_t *data_mac(mee_t *m, uint64_t idx) { return m->dram + m->off_dmac + idx * 16; }

// MAC input header binds position + freshness: [level][index][version].
static void mac_of(mee_t *m, uint8_t level, uint64_t idx, uint64_t version,
                   const uint8_t *payload, size_t plen, uint8_t out[16]) {
    uint8_t *buf = m->scratch;
    buf[0] = level;
    memcpy(buf + 1, &idx, 8);
    memcpy(buf + 9, &version, 8);
    memcpy(buf + 17, payload, plen);
    aes128_cmac_rk(m->rk_mac, m->mk1, m->mk2, buf, 17 + plen, out);
}

static void data_iv(uint64_t idx, uint64_t version, uint8_t iv[16]) {
    memset(iv, 0, 16);
    memcpy(iv, &idx, 6);          // 48-bit block index
    memcpy(iv + 6, &version, 8);  // 64-bit version; low 2 bytes = chunk counter
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

int mee_init(mee_t *m, int A, int H, size_t BS,
             const uint8_t kenc[16], const uint8_t kmac[16]) {
    if (A < 2 || A > MEE_MAX_ARITY || H < 1 || H > MEE_MAX_HEIGHT) return -1;
    memset(m, 0, sizeof(*m));
    m->A = A; m->H = H; m->BS = BS;
    m->powA[0] = 1;
    for (int i = 1; i <= H; i++) m->powA[i] = m->powA[i - 1] * A;
    m->nblk = m->powA[H];
    memcpy(m->kenc, kenc, 16);
    memcpy(m->kmac, kmac, 16);
    aes128_expand(kenc, m->rk_enc);
    aes128_expand(kmac, m->rk_mac);
    aes128_cmac_subkeys(m->rk_mac, m->mk1, m->mk2);
    { size_t maxpl = BS > (size_t)A * 8 ? BS : (size_t)A * 8; m->scratch = malloc(17 + maxpl); }

    size_t off = 0;
    m->off_data = off; off += m->nblk * BS;
    m->off_dmac = off; off += m->nblk * 16;
    for (int L = 1; L <= H - 1; L++) {
        m->off_nctr[L] = off; off += nodes_at(m, L) * A * 8;
        m->off_nmac[L] = off; off += nodes_at(m, L) * 16;
    }
    m->dram_len = off;
    m->dram = calloc(1, off);
    if (!m->dram) return -1;

    // Consistent initial image: all counters 0 (data + nodes), all-zero plaintext.
    uint8_t zero[4096] = {0}, iv[16], ct[4096];
    for (uint64_t b = 0; b < m->nblk; b++) {
        data_iv(b, 0, iv);
        aes128_ctr_rk(m->rk_enc, iv, zero, ct, BS);
        memcpy(data_ct(m, b), ct, BS);
        mac_of(m, (uint8_t)H, b, 0, ct, BS, data_mac(m, b));
    }
    for (int L = 1; L <= H - 1; L++)
        for (uint64_t n = 0; n < nodes_at(m, L); n++)
            mac_of(m, (uint8_t)L, n, 0,
                   (uint8_t *)node_ctrs(m, L, n), A * 8, node_mac(m, L, n));
    // root counters already 0 (trusted)
    return 0;
}

void mee_free(mee_t *m) { free(m->dram); free(m->scratch); m->dram = NULL; m->scratch = NULL; }

// Verify the path root->leaf for `idx`. On success copy each level's verified
// counters into ctrs[L][.] (L=1..H-1) and return the data version. -1 on fail.
static int verify_path(mee_t *m, uint64_t idx,
                       uint64_t ctrs[MEE_MAX_HEIGHT][MEE_MAX_ARITY],
                       uint64_t *dataver_out) {
    uint64_t parent[MEE_MAX_ARITY];
    memcpy(parent, m->root, m->A * 8);                 // level 0 = trusted root
    for (int L = 1; L <= m->H - 1; L++) {
        uint64_t nidx = idx / m->powA[m->H - L];
        uint64_t version = parent[nidx % m->A];        // anchored in parent
        uint64_t *stored = node_ctrs(m, L, nidx);
        uint8_t mac[16];
        mac_of(m, (uint8_t)L, nidx, version, (uint8_t *)stored, m->A * 8, mac);
        if (!ct_eq(mac, node_mac(m, L, nidx), 16)) return -1;
        memcpy(ctrs[L], stored, m->A * 8);
        memcpy(parent, stored, m->A * 8);
    }
    uint64_t dataver = parent[idx % m->A];             // leaf counter node slot
    uint8_t mac[16];
    mac_of(m, (uint8_t)m->H, idx, dataver, data_ct(m, idx), m->BS, mac);
    if (!ct_eq(mac, data_mac(m, idx), 16)) return -1;
    *dataver_out = dataver;
    return 0;
}

int mee_read(mee_t *m, uint64_t idx, uint8_t *out) {
    if (idx >= m->nblk) return -1;
    uint64_t ctrs[MEE_MAX_HEIGHT][MEE_MAX_ARITY], dataver;
    if (verify_path(m, idx, ctrs, &dataver) != 0) return -1;
    uint8_t iv[16];
    data_iv(idx, dataver, iv);
    aes128_ctr_rk(m->rk_enc, iv, data_ct(m, idx), out, m->BS);
    return 0;
}

int mee_write(mee_t *m, uint64_t idx, const uint8_t *in) {
    if (idx >= m->nblk) return -1;
    uint64_t ctrs[MEE_MAX_HEIGHT][MEE_MAX_ARITY], dataver;
    if (verify_path(m, idx, ctrs, &dataver) != 0) return -1;   // refuse on tampered state

    // bump data version (in the leaf counter node, or root when H==1)
    uint64_t newver;
    if (m->H == 1) { m->root[idx % m->A] += 1; newver = m->root[idx % m->A]; }
    else { ctrs[m->H - 1][idx % m->A] += 1; newver = ctrs[m->H - 1][idx % m->A]; }

    uint8_t iv[16], ct[4096];
    data_iv(idx, newver, iv);
    aes128_ctr_rk(m->rk_enc, iv, in, ct, m->BS);
    memcpy(data_ct(m, idx), ct, m->BS);
    mac_of(m, (uint8_t)m->H, idx, newver, ct, m->BS, data_mac(m, idx));

    // cascade: re-version + re-MAC each node up to the trusted root
    for (int L = m->H - 1; L >= 1; L--) {
        uint64_t nidx = idx / m->powA[m->H - L];
        uint64_t ver;
        if (L == 1) { m->root[nidx % m->A] += 1; ver = m->root[nidx % m->A]; }
        else { ctrs[L - 1][nidx % m->A] += 1; ver = ctrs[L - 1][nidx % m->A]; }
        memcpy(node_ctrs(m, L, nidx), ctrs[L], m->A * 8);
        mac_of(m, (uint8_t)L, nidx, ver, (uint8_t *)ctrs[L], m->A * 8, node_mac(m, L, nidx));
    }
    return 0;
}
