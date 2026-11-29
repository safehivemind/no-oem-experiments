#include "scope_transfer.h"
#include "scope_session.h"
#include <assert.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static uint8_t aes_key[32], scope_scalar[32], expected_scope_pub[65],
    expected_ephemeral_pub[65];
static unsigned imports, destroyed;

static void from_hex(const char *hex, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned value;
    assert(sscanf(hex + 2 * i, "%2x", &value) == 1);
    out[i] = (uint8_t)value;
  }
}

int scope_key_export_for_transfer(enum scope_key_kind scope, uint8_t out[32]) {
  assert(scope == SCOPE_KEY_CATEGORY);
  memcpy(out, scope_scalar, 32);
  return 0;
}
int scope_key_import(enum scope_key_kind scope, const uint8_t scalar[32],
                     const uint8_t public_key[65]) {
  assert(scope == SCOPE_KEY_OVERALL);
  if (memcmp(scalar, scope_scalar, 32) ||
      memcmp(public_key, expected_scope_pub, 65)) return -1;
  imports++;
  return 0;
}
int scope_session_sender(const uint8_t recipient_public_key[65],
                         const uint8_t transcript_digest[32],
                         uint8_t ephemeral_public_key[65],
                         psa_key_id_t *key) {
  assert(recipient_public_key[0] == 4 && transcript_digest[0] == 0xd6);
  memcpy(ephemeral_public_key, expected_ephemeral_pub, 65);
  *key = 55;
  return 0;
}
int scope_session_receiver(psa_key_id_t recipient_private_key,
                           const uint8_t ephemeral_public_key[65],
                           const uint8_t transcript_digest[32],
                           psa_key_id_t *key) {
  assert(recipient_private_key == 77 && transcript_digest[0] == 0xd6);
  assert(!memcmp(ephemeral_public_key, expected_ephemeral_pub, 65));
  *key = 55;
  return 0;
}
psa_status_t psa_destroy_key(psa_key_id_t key) {
  assert(key == 55);
  destroyed++;
  return PSA_SUCCESS;
}
psa_status_t psa_generate_random(uint8_t *nonce, size_t n) {
  assert(n == 12);
  memset(nonce, 0x11, n); /* Deterministic test only. */
  return PSA_SUCCESS;
}
psa_status_t psa_aead_encrypt(psa_key_id_t key, uint32_t alg,
                              const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *input, size_t input_len,
                              uint8_t *out, size_t cap, size_t *out_len) {
  assert(key == 55 && alg == PSA_ALG_GCM);
  assert(nonce_len == 12 && aad_len == 32 && input_len == 32 && cap == 48);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int n = 0, written = 0;
  assert(ctx);
  assert(EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1);
  assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1);
  assert(EVP_EncryptInit_ex(ctx, NULL, NULL, aes_key, nonce) == 1);
  assert(EVP_EncryptUpdate(ctx, NULL, &n, aad, 32) == 1);
  assert(EVP_EncryptUpdate(ctx, out, &written, input, 32) == 1);
  assert(EVP_EncryptFinal_ex(ctx, out + written, &n) == 1);
  written += n;
  assert(written == 32);
  assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + 32) == 1);
  EVP_CIPHER_CTX_free(ctx);
  *out_len = 48;
  return PSA_SUCCESS;
}
psa_status_t psa_aead_decrypt(psa_key_id_t key, uint32_t alg,
                              const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *input, size_t input_len,
                              uint8_t *out, size_t cap, size_t *out_len) {
  assert(key == 55 && alg == PSA_ALG_GCM);
  assert(nonce_len == 12 && aad_len == 32 && input_len == 48 && cap == 32);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int n = 0, written = 0;
  assert(ctx);
  assert(EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1);
  assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1);
  assert(EVP_DecryptInit_ex(ctx, NULL, NULL, aes_key, nonce) == 1);
  assert(EVP_DecryptUpdate(ctx, NULL, &n, aad, 32) == 1);
  assert(EVP_DecryptUpdate(ctx, out, &written, input, 32) == 1);
  assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             (void *)(input + 32)) == 1);
  int ok = EVP_DecryptFinal_ex(ctx, out + written, &n);
  EVP_CIPHER_CTX_free(ctx);
  if (ok != 1) return -1;
  *out_len = (size_t)(written + n);
  return PSA_SUCCESS;
}

int main(void) {
  uint8_t digest[32], recipient_pub[65], ephemeral[65], nonce[12],
      ciphertext[48], expected_ciphertext[48];
  from_hex("029cc4952be33a31282a247cf6d4d62f1aaa01e4cc1d48c7dc9fcf4f2ee9556f",
           aes_key, 32);
  from_hex("000000000000000000000000000000000000000000000000000000000000012f",
           scope_scalar, 32);
  from_hex("d63578710a2fe49c3c3c93d35c16704f86db173fdd1dfec4ecaa754d9df2012d",
           digest, 32);
  from_hex("04cfc746589e4a140785b3bf94c7269ad1b17ad259fbe717c276ae0b0e749833a"
           "f9ee25d020b5be979be4f9367e271322ce8a1006aef0e41f611e7bb1930978ef8",
           recipient_pub, 65);
  from_hex("0404905e75173ba660cb54fa02c6f8cecb5f5f13eb7c354ef27c1668a7dbce0c1"
           "a7363d88cfba339ffc79c9753dbe94d40f8a5658959d57023530dfc1901ca65dd",
           expected_ephemeral_pub, 65);
  from_hex("043464391fade61eaa660d8366bba0e9fe0e37726b045f3cfe0e5871836c8d58a7"
           "1c5c5df95d718360f86299a4d7b1ac00c9a4a9f96395fbc6230463e84836906b",
           expected_scope_pub, 65);
  from_hex("d198802d0618c4bbe69ad4b1ac4837cc1ece6fc20af9891aa4a269271bc973e7"
           "ca6e54b9c5f2838aaa354ef2e8da5887",
           expected_ciphertext, 48);
  assert(scope_transfer_seal_ecdh(SCOPE_KEY_CATEGORY, recipient_pub, digest,
                                  ephemeral, nonce, ciphertext) == 0);
  assert(!memcmp(ephemeral, expected_ephemeral_pub, 65));
  assert(!memcmp(ciphertext, expected_ciphertext, 48));
  assert(scope_transfer_open_ecdh(SCOPE_KEY_OVERALL, 77, ephemeral, digest,
                                  nonce, ciphertext, expected_scope_pub) == 0);
  assert(imports == 1 && destroyed == 2);
  ciphertext[0] ^= 1;
  assert(scope_transfer_open_ecdh(SCOPE_KEY_OVERALL, 77, ephemeral, digest,
                                  nonce, ciphertext, expected_scope_pub) == -1);
  assert(imports == 1);
  return 0;
}
