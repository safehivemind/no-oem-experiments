// Software Memory Encryption Engine — confidentiality + integrity + anti-replay
// for an untrusted memory region, à la the SGX MEE.
//
// Threat model: an ACTIVE attacker who can read, modify, AND replay everything
// in the untrusted store ("DRAM" reachable by a bus interposer). The ONLY
// trusted state is the small root the engine holds internally (keys + the root
// counters) — in a real deployment that lives in CPU registers / on-die SRAM,
// off the DRAM bus. This is the part a measured kernel must pin on-die.
//
// Guarantees, for any sequence of reads/writes:
//   confidentiality — the untrusted store holds only AES-CTR ciphertext.
//   integrity       — any modification of any untrusted byte makes the next
//                     read of the affected block FAIL (CMAC mismatch).
//   anti-replay     — substituting an OLD (ciphertext,counters,MAC) image fails,
//                     because freshness is anchored in the trusted root counters
//                     through the versioned counter tree.
#ifndef MEE_H
#define MEE_H
#include <stdint.h>
#include <stddef.h>

#define MEE_MAX_ARITY 8
#define MEE_MAX_HEIGHT 6

typedef struct {
    int A, H;                 // counter-tree arity and height; data blocks = A^H
    size_t BS;                // data block size (bytes)
    uint64_t nblk;            // A^H
    uint64_t powA[MEE_MAX_HEIGHT + 1];

    uint8_t kenc[16], kmac[16];          // TRUSTED: keys (registers)
    uint64_t root[MEE_MAX_ARITY];        // TRUSTED: root counters (on-die)

    uint8_t rk_enc[176], rk_mac[176];    // precomputed AES key schedules (TRUSTED)
    uint8_t mk1[16], mk2[16];            // precomputed CMAC subkeys (TRUSTED)
    uint8_t *scratch;                    // preallocated MAC input buffer

    uint8_t *dram;            // UNTRUSTED store (attacker-controlled)
    size_t dram_len;
    size_t off_data, off_dmac;           // region offsets within dram
    size_t off_nctr[MEE_MAX_HEIGHT];     // counter bytes per level (1..H-1)
    size_t off_nmac[MEE_MAX_HEIGHT];     // node MACs per level (1..H-1)
} mee_t;

// Initialize: allocates/zeros the untrusted store, writes a consistent initial
// (all-zero plaintext) protected image, sets the trusted root.
int  mee_init(mee_t *m, int arity, int height, size_t block_size,
              const uint8_t kenc[16], const uint8_t kmac[16]);
void mee_free(mee_t *m);

// Protected access. Return 0 on success, -1 on integrity/replay failure.
int  mee_read(mee_t *m, uint64_t idx, uint8_t *out);
int  mee_write(mee_t *m, uint64_t idx, const uint8_t *in);

#endif
