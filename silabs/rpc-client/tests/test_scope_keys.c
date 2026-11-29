#include "scope_keys.h"
#include "psa/crypto.h"
#include <assert.h>
#include <string.h>

static unsigned present[2], generated, imported, destroyed, signed_count;
static uint8_t expected[2][65];
static const uint8_t category_scope[32] = {1};
static int index_of(psa_key_id_t id) {
  return id == 0x7110 ? 0 : id == 0x7111 ? 1 : -1;
}
void psa_set_key_id(psa_key_attributes_t *a, psa_key_id_t v) { a->id = v; }
void psa_set_key_lifetime(psa_key_attributes_t *a, uint32_t v) { a->lifetime = v; }
void psa_set_key_type(psa_key_attributes_t *a, uint32_t v) { a->type = v; }
void psa_set_key_bits(psa_key_attributes_t *a, uint32_t v) { a->bits = v; }
void psa_set_key_usage_flags(psa_key_attributes_t *a, uint32_t v) { a->usage = v; }
void psa_set_key_algorithm(psa_key_attributes_t *a, uint32_t v) { a->alg = v; }
void psa_reset_key_attributes(psa_key_attributes_t *a) { memset(a, 0, sizeof *a); }
psa_status_t psa_get_key_attributes(psa_key_id_t id, psa_key_attributes_t *a) {
  int i = index_of(id);
  assert(i >= 0);
  if (!present[i]) return PSA_ERROR_DOES_NOT_EXIST;
  a->id = id;
  return PSA_SUCCESS;
}
static void check_attributes(const psa_key_attributes_t *a) {
  assert(index_of(a->id) >= 0);
  assert(a->lifetime == PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(1, 1));
  assert(a->type == PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  assert(a->bits == 256);
  assert(a->usage == (PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT));
  assert(a->alg == PSA_ALG_ECDSA(PSA_ALG_SHA_256));
}
psa_status_t psa_generate_key(const psa_key_attributes_t *a, psa_key_id_t *id) {
  check_attributes(a);
  assert(!present[index_of(a->id)]);
  present[index_of(a->id)] = 1;
  *id = a->id;
  generated++;
  return PSA_SUCCESS;
}
psa_status_t psa_import_key(const psa_key_attributes_t *a, const uint8_t *key,
                            size_t n, psa_key_id_t *id) {
  check_attributes(a);
  assert(key && n == 32 && !present[index_of(a->id)]);
  present[index_of(a->id)] = 1;
  *id = a->id;
  imported++;
  return PSA_SUCCESS;
}
psa_status_t psa_export_public_key(psa_key_id_t id, uint8_t *out,
                                   size_t cap, size_t *n) {
  int i = index_of(id);
  if (i < 0 || !present[i] || cap < 65) return -1;
  memcpy(out, expected[i], 65);
  *n = 65;
  return PSA_SUCCESS;
}
psa_status_t psa_export_key(psa_key_id_t id, uint8_t *out,
                            size_t cap, size_t *n) {
  int i = index_of(id);
  if (i < 0 || !present[i] || cap < 32) return -1;
  memset(out, 0x5a, 32);
  *n = 32;
  return PSA_SUCCESS;
}
psa_status_t psa_destroy_key(psa_key_id_t id) {
  present[index_of(id)] = 0;
  destroyed++;
  return PSA_SUCCESS;
}
psa_status_t psa_hash_compute(uint32_t alg, const uint8_t *message,
                              size_t n, uint8_t *hash, size_t cap, size_t *out) {
  assert(alg == PSA_ALG_SHA_256 && cap == 32);
  assert((n == 18 && !memcmp(message, "No-OEM Graffiti: x", n)) ||
         (n == 142 && !memcmp(message, "No-OEM Graffiti v1", 18)));
  memset(hash, 0x33, 32);
  *out = 32;
  return PSA_SUCCESS;
}
psa_status_t psa_sign_hash(psa_key_id_t id, uint32_t alg, const uint8_t *hash,
                           size_t n, uint8_t *sig, size_t cap, size_t *out) {
  assert(index_of(id) >= 0 && present[index_of(id)]);
  assert(alg == PSA_ALG_ECDSA(PSA_ALG_SHA_256) && n == 32 && cap == 64);
  assert(hash[0] == 0x33);
  memset(sig, (int)id, 64);
  *out = 64;
  signed_count++;
  return PSA_SUCCESS;
}
int main(void) {
  uint8_t pub[65], secret[32] = {1}, a[64], b[64];
  expected[0][0] = expected[1][0] = 4;
  expected[1][1] = 2;
  assert(scope_key_create(SCOPE_KEY_CATEGORY, pub) == 0);
  assert(generated == 1 && !memcmp(pub, expected[0], 65));
  uint8_t exported[32];
  assert(scope_key_export_for_transfer(SCOPE_KEY_CATEGORY, exported) == 0);
  assert(exported[0] == 0x5a);
  assert(scope_key_create(SCOPE_KEY_CATEGORY, pub) == -1);
  assert(generated == 1);
  memset(a, 0xaa, sizeof a);
  memset(b, 0xbb, sizeof b);
  assert(scope_keys_sign_graffiti(expected[0], expected[1], category_scope,
                                  (const uint8_t *)"x", 1, a, b) == -1);
  for (size_t i = 0; i < 64; i++) assert(a[i] == 0 && b[i] == 0);
  uint8_t wrong[65] = {4};
  wrong[1] = 1;
  assert(scope_key_import(SCOPE_KEY_OVERALL, secret, wrong) == -1);
  assert(imported == 1 && destroyed == 1 && !present[1]);
  assert(scope_key_import(SCOPE_KEY_OVERALL, secret, expected[1]) == 0);
  assert(scope_key_import(SCOPE_KEY_OVERALL, secret, expected[1]) == -1);
  assert(scope_keys_sign_graffiti(expected[0], wrong, category_scope,
                                  (const uint8_t *)"x", 1, a, b) == -1);
  assert(signed_count == 0);
  assert(scope_keys_sign_graffiti(expected[0], expected[1], category_scope,
                                  (const uint8_t *)"x", 1, a, b) == 0);
  assert(signed_count == 2 && a[0] == 0x10 && b[0] == 0x11);
  return 0;
}
