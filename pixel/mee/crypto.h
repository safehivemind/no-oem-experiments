// Self-contained AES-128 + AES-CMAC + AES-CTR (no libc crypto).
// Kernel-faithful: a real MEE would use the ARMv8 crypto extension here.
#ifndef MEE_CRYPTO_H
#define MEE_CRYPTO_H
#include <stdint.h>
#include <stddef.h>

void aes128_expand(const uint8_t key[16], uint8_t rk[176]);
void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]);
extern int g_aes_use_ce;
void aes128_encrypt_block_ce(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]);

// AES-128-CMAC over msg -> mac[16]  (NIST SP 800-38B)
void aes128_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]);

// AES-128-CTR: encrypt/decrypt (same op). iv[16] is the initial counter block.
void aes128_ctr_xcrypt(const uint8_t key[16], const uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len);

// Pre-expanded fast paths (no per-call key expansion / subkey derivation).
// Precompute rk via aes128_expand() and subkeys via aes128_cmac_subkeys() once.
void aes128_cmac_subkeys(const uint8_t rk[176], uint8_t K1[16], uint8_t K2[16]);
void aes128_cmac_rk(const uint8_t rk[176], const uint8_t K1[16], const uint8_t K2[16],
                    const uint8_t *msg, size_t len, uint8_t mac[16]);
void aes128_ctr_rk(const uint8_t rk[176], const uint8_t iv[16],
                   const uint8_t *in, uint8_t *out, size_t len);

#endif
