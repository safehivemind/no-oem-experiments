#include "scope_session.h"
#include <assert.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <string.h>

static psa_key_id_t next_id = 100;
static uint8_t hmac_key[32], aes_key[2][32];
static unsigned aes_count, destroyed;
static unsigned signing_generated;
static void from_hex(const char *hex, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned value;
    assert(sscanf(hex + 2 * i, "%2x", &value) == 1);
    out[i] = (uint8_t)value;
  }
}

void psa_set_key_id(psa_key_attributes_t *a, psa_key_id_t v) { a->id = v; }
void psa_set_key_lifetime(psa_key_attributes_t *a, uint32_t v) { a->lifetime = v; }
void psa_set_key_type(psa_key_attributes_t *a, uint32_t v) { a->type = v; }
void psa_set_key_bits(psa_key_attributes_t *a, uint32_t v) { a->bits = v; }
void psa_set_key_usage_flags(psa_key_attributes_t *a, uint32_t v) { a->usage = v; }
void psa_set_key_algorithm(psa_key_attributes_t *a, uint32_t v) { a->alg = v; }
void psa_reset_key_attributes(psa_key_attributes_t *a) { memset(a, 0, sizeof *a); }

psa_status_t psa_generate_key(const psa_key_attributes_t *a, psa_key_id_t *id) {
  assert(a->type == PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  assert(a->bits == 256);
  if (a->alg == PSA_ALG_ECDH) {
    assert(a->usage == PSA_KEY_USAGE_DERIVE);
  } else {
    assert(a->alg == PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    assert(a->usage == (PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT));
    signing_generated++;
  }
  *id = ++next_id;
  return PSA_SUCCESS;
}
psa_status_t psa_export_public_key(psa_key_id_t id, uint8_t *out,
                                   size_t cap, size_t *n) {
  assert(cap == 65);
  memset(out, 0, 65);
  out[0] = 4;
  out[64] = (uint8_t)id;
  *n = 65;
  return PSA_SUCCESS;
}
psa_status_t psa_raw_key_agreement(uint32_t alg, psa_key_id_t own,
                                   const uint8_t *peer, size_t peer_len,
                                   uint8_t *out, size_t cap, size_t *n) {
  assert(alg == PSA_ALG_ECDH && peer_len == 65 && cap == 32);
  if (peer[0] != 4) return -1;
  assert(own);
  from_hex("dbdc1ed8c294165dcbf3b35099076aa6834890a1d84337d0a9f302e7137cc2bd",
           out, 32);
  *n = 32;
  return PSA_SUCCESS;
}
psa_status_t psa_import_key(const psa_key_attributes_t *a,
                            const uint8_t *data, size_t n, psa_key_id_t *id) {
  assert(n == 32);
  if (a->type == PSA_KEY_TYPE_HMAC) {
    assert(a->usage == PSA_KEY_USAGE_SIGN_MESSAGE);
    memcpy(hmac_key, data, 32);
  } else {
    assert(a->type == PSA_KEY_TYPE_AES);
    assert(a->usage == (PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT));
    assert(a->alg == PSA_ALG_GCM && aes_count < 2);
    memcpy(aes_key[aes_count++], data, 32);
  }
  *id = ++next_id;
  return PSA_SUCCESS;
}
psa_status_t psa_mac_compute(psa_key_id_t id, uint32_t alg,
                             const uint8_t *message, size_t n,
                             uint8_t *out, size_t cap, size_t *out_len) {
  assert(id && alg == PSA_ALG_HMAC(PSA_ALG_SHA_256) && n && cap == 32);
  unsigned digest_len = 0;
  if (!HMAC(EVP_sha256(), hmac_key, 32, message, n, out, &digest_len) ||
      digest_len != 32) return -1;
  *out_len = digest_len;
  return PSA_SUCCESS;
}
psa_status_t psa_destroy_key(psa_key_id_t id) {
  assert(id);
  destroyed++;
  return PSA_SUCCESS;
}

int main(void) {
  uint8_t recipient_pub[65], sender_pub[65], digest[32], expected_aes[32];
  from_hex("d63578710a2fe49c3c3c93d35c16704f86db173fdd1dfec4ecaa754d9df2012d",
           digest, 32);
  from_hex("029cc4952be33a31282a247cf6d4d62f1aaa01e4cc1d48c7dc9fcf4f2ee9556f",
           expected_aes, 32);
  psa_key_id_t recipient = 0, sender_aes = 0, recipient_aes = 0;
  assert(scope_session_recipient_create(&recipient, recipient_pub) == 0);
  assert(recipient && recipient_pub[0] == 4);
  assert(scope_session_sender(recipient_pub, digest, sender_pub, &sender_aes) == 0);
  assert(sender_pub[0] == 4 && sender_aes && destroyed >= 3);
  assert(scope_session_receiver(recipient, sender_pub, digest, &recipient_aes) == 0);
  assert(recipient_aes && aes_count == 2);
  assert(!memcmp(aes_key[0], aes_key[1], 32));
  assert(!memcmp(aes_key[0], expected_aes, 32));
  uint8_t zero_digest[32] = {0};
  assert(scope_session_sender(recipient_pub, zero_digest, sender_pub, &sender_aes) == -1);
  sender_pub[0] = 0;
  assert(scope_session_receiver(recipient, sender_pub, digest, &recipient_aes) == -1);
  return 0;
}
