/* Reuse the scope-slot PSA fake, then add an AEAD fake to check transfer flow.
 * The real AES-GCM implementation is supplied by PSA in the SDK build. */
#define main scope_keys_test_main
#include "test_scope_keys.c"
#undef main
#include "scope_transfer.h"

int scope_session_sender(const uint8_t recipient_public_key[65],
                         const uint8_t transcript_digest[32],
                         uint8_t ephemeral_public_key[65],
                         psa_key_id_t *aes_key) {
  assert(recipient_public_key[0] == 4 && transcript_digest[0] == 0x21);
  memset(ephemeral_public_key, 0, 65);
  ephemeral_public_key[0] = 4;
  *aes_key = 55;
  return 0;
}
int scope_session_receiver(psa_key_id_t recipient_private_key,
                           const uint8_t ephemeral_public_key[65],
                           const uint8_t transcript_digest[32],
                           psa_key_id_t *aes_key) {
  assert(recipient_private_key == 66 && ephemeral_public_key[0] == 4);
  assert(transcript_digest[0] == 0x21);
  *aes_key = 55;
  return 0;
}

psa_status_t psa_generate_random(uint8_t *out, size_t n) {
  assert(n == 12);
  memset(out, 0x77, n);
  return PSA_SUCCESS;
}
psa_status_t psa_aead_encrypt(psa_key_id_t key, uint32_t alg,
                              const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *input, size_t input_len,
                              uint8_t *output, size_t cap, size_t *out_len) {
  assert(key == 55 && alg == PSA_ALG_GCM);
  assert(nonce_len == 12 && nonce[0] == 0x77 && aad_len == 32);
  assert(input_len == 32 && cap == 48);
  for (size_t i = 0; i < 32; i++) output[i] = input[i] ^ 0x55;
  memset(output + 32, aad[0] ^ output[0], 16);
  *out_len = 48;
  return PSA_SUCCESS;
}
psa_status_t psa_aead_decrypt(psa_key_id_t key, uint32_t alg,
                              const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *input, size_t input_len,
                              uint8_t *output, size_t cap, size_t *out_len) {
  assert(key == 55 && alg == PSA_ALG_GCM);
  assert(nonce_len == 12 && nonce[0] == 0x77 && aad_len == 32);
  assert(input_len == 48 && cap == 32);
  for (size_t i = 32; i < 48; i++)
    if (input[i] != (uint8_t)(aad[0] ^ input[0])) return -1;
  for (size_t i = 0; i < 32; i++) output[i] = input[i] ^ 0x55;
  *out_len = 32;
  return PSA_SUCCESS;
}

int main(void) {
  scope_keys_test_main();
  present[1] = 0; /* Simulate a recipient with an empty overall slot. */
  uint8_t aad[32] = {0x21}, nonce[12], cipher[48];
  uint8_t zero_aad[32] = {0};
  assert(scope_transfer_seal(SCOPE_KEY_CATEGORY, 55, zero_aad,
                             nonce, cipher) == -1);
  assert(scope_transfer_seal(SCOPE_KEY_CATEGORY, 55, aad, nonce, cipher) == 0);
  assert(nonce[0] == 0x77 && cipher[0] == (0x5a ^ 0x55));
  aad[0] ^= 1;
  assert(scope_transfer_open(SCOPE_KEY_OVERALL, 55, aad, nonce, cipher,
                             expected[1]) == -1);
  assert(!present[1]);
  aad[0] ^= 1;
  cipher[32] ^= 1;
  assert(scope_transfer_open(SCOPE_KEY_OVERALL, 55, aad, nonce, cipher,
                             expected[1]) == -1);
  assert(!present[1]);
  cipher[32] ^= 1;
  uint8_t wrong_public[65] = {4};
  assert(scope_transfer_open(SCOPE_KEY_OVERALL, 55, aad, nonce, cipher,
                             wrong_public) == -1);
  assert(!present[1]);
  assert(scope_transfer_open(SCOPE_KEY_OVERALL, 55, aad, nonce, cipher,
                             expected[1]) == 0);
  assert(present[1]);
  assert(scope_transfer_open(SCOPE_KEY_OVERALL, 55, aad, nonce, cipher,
                             expected[1]) == -1); /* No overwrite. */
  present[1] = 0;
  uint8_t ephemeral[65];
  unsigned destroyed_before = destroyed;
  assert(scope_transfer_seal_ecdh(SCOPE_KEY_CATEGORY, expected[1], aad,
                                  ephemeral, nonce, cipher) == 0);
  assert(ephemeral[0] == 4 && destroyed == destroyed_before + 1);
  assert(scope_transfer_open_ecdh(SCOPE_KEY_OVERALL, 66, ephemeral, aad,
                                  nonce, cipher, expected[1]) == 0);
  assert(present[1] && destroyed == destroyed_before + 2);
  return 0;
}
