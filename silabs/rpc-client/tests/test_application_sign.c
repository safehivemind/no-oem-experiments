#include "application_sign.h"
#include <assert.h>
#include <string.h>

static unsigned hashes, signs;
static int fail_second;
static const uint8_t scope[32] = {1};

psa_status_t psa_hash_compute(uint32_t alg, const uint8_t *input,
                              size_t input_length, uint8_t *hash,
                              size_t hash_size, size_t *hash_length) {
  static const uint8_t expected[] = "No-OEM Graffiti: hello";
  assert(alg == PSA_ALG_SHA_256);
  assert((input_length == sizeof expected - 1 &&
          !memcmp(input, expected, input_length)) ||
         (input_length == 142 &&
          !memcmp(input, "No-OEM Graffiti v1", 18)));
  assert(hash_size == 32);
  memset(hash, 0x5a, 32);
  *hash_length = 32;
  hashes++;
  return PSA_SUCCESS;
}

psa_status_t psa_sign_hash(psa_key_id_t key, uint32_t alg,
                           const uint8_t *hash, size_t hash_length,
                           uint8_t *signature, size_t signature_size,
                           size_t *signature_length) {
  assert(key == 11 || key == 22);
  assert(alg == PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  assert(hash_length == 32 && signature_size == 64);
  for (size_t i = 0; i < 32; i++) assert(hash[i] == 0x5a);
  signs++;
  if (fail_second && signs == 2) return -1;
  memset(signature, (int)key, 64);
  *signature_length = 64;
  return PSA_SUCCESS;
}

int main(void) {
  uint8_t a[64], b[64];
  static const uint8_t suffix[] = "hello";
  assert(application_sign_graffiti(11, 22, scope, suffix, 5, a, b) == 0);
  assert(hashes == 4 && signs == 2);
  assert(a[0] == 11 && b[0] == 22);
  hashes = signs = 0;
  assert(application_sign_graffiti(11, 11, scope, suffix, 5, a, b) == -1);
  assert(hashes == 0 && signs == 0);
  for (size_t i = 0; i < 64; i++) assert(a[i] == 0 && b[i] == 0);
  memset(a, 0xaa, sizeof a);
  memset(b, 0xbb, sizeof b);
  assert(application_sign_graffiti(11, 22, scope,
                                   (const uint8_t *)"\xff", 1, a, b) == -1);
  assert(hashes == 0 && signs == 0);
  for (size_t i = 0; i < 64; i++) assert(a[i] == 0 && b[i] == 0);
  fail_second = 1;
  assert(application_sign_graffiti(11, 22, scope, suffix, 5, a, b) == -1);
  for (size_t i = 0; i < 64; i++) assert(a[i] == 0 && b[i] == 0);
  return 0;
}
