#define main scope_session_test_main
#include "test_scope_session.c"
#undef main
#include "scope_selftest.h"

static int custody_checked;
int scope_custody_v1_selftest(void) { custody_checked++; return 0; }

psa_status_t psa_export_key(psa_key_id_t key, uint8_t *out,
                            size_t cap, size_t *n) {
  assert(key && cap == 32);
  memset(out, 0x55, 32);
  *n = 32;
  return PSA_SUCCESS;
}
psa_status_t psa_hash_compute(uint32_t alg, const uint8_t *message,
                              size_t n, uint8_t *out, size_t cap, size_t *out_len) {
  static const uint8_t expected[] = "No-OEM Graffiti: selftest";
  assert(alg == PSA_ALG_SHA_256 && cap == 32);
  assert((n == sizeof expected - 1 && !memcmp(message, expected, n)) ||
         (n == 142 && !memcmp(message, "No-OEM Graffiti v1", 18)));
  memset(out, 0x44, 32);
  *out_len = 32;
  return PSA_SUCCESS;
}
psa_status_t psa_sign_hash(psa_key_id_t key, uint32_t alg,
                           const uint8_t *digest, size_t n,
                           uint8_t *sig, size_t cap, size_t *out_len) {
  assert(key && alg == PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  assert(n == 32 && cap == 64 && digest[0] == 0x44);
  memset(sig, (int)key, 64);
  *out_len = 64;
  return PSA_SUCCESS;
}

psa_status_t psa_generate_random(uint8_t *out, size_t n) {
  memset(out, n == 12 ? 0x11 : 0x22, n);
  return PSA_SUCCESS;
}
psa_status_t psa_aead_encrypt(psa_key_id_t key, uint32_t alg,
                              const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *input, size_t input_len,
                              uint8_t *out, size_t cap, size_t *out_len) {
  assert(key && alg == PSA_ALG_GCM && nonce_len == 12);
  assert(nonce[0] == 0x11 && aad_len == 32 && input_len == 32 && cap == 48);
  for (size_t i = 0; i < 32; i++) out[i] = input[i] ^ aes_key[0][i];
  memset(out + 32, aad[0] ^ out[0], 16);
  *out_len = 48;
  return PSA_SUCCESS;
}
psa_status_t psa_aead_decrypt(psa_key_id_t key, uint32_t alg,
                              const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *input, size_t input_len,
                              uint8_t *out, size_t cap, size_t *out_len) {
  assert(key && alg == PSA_ALG_GCM && nonce_len == 12);
  assert(nonce[0] == 0x11 && aad_len == 32 && input_len == 48 && cap == 32);
  for (size_t i = 32; i < 48; i++)
    if (input[i] != (uint8_t)(aad[0] ^ input[0])) return -1;
  for (size_t i = 0; i < 32; i++) out[i] = input[i] ^ aes_key[1][i];
  *out_len = 32;
  return PSA_SUCCESS;
}

int main(void) {
  assert(scope_crypto_selftest() == 0);
  assert(aes_count == 2);
  assert(!memcmp(aes_key[0], aes_key[1], 32));
  assert(signing_generated == 2);
  assert(custody_checked == 1);
  return 0;
}
