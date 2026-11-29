#include "scope_keys.h"
#include "application_sign.h"
#include "sl_psa_values.h"
#include "psa/crypto.h"
#include <string.h>

/* User-range PSA IDs. A later epoch protocol must specify how these slots are
 * rotated; neither API silently overwrites a previously committed key. */
#define CATEGORY_KEY_ID ((psa_key_id_t)0x7110)
#define OVERALL_KEY_ID  ((psa_key_id_t)0x7111)

static psa_key_id_t slot(enum scope_key_kind scope) {
  if (scope == SCOPE_KEY_CATEGORY) return CATEGORY_KEY_ID;
  if (scope == SCOPE_KEY_OVERALL) return OVERALL_KEY_ID;
  return 0;
}

static int absent(psa_key_id_t id) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_status_t st = psa_get_key_attributes(id, &attr);
  psa_reset_key_attributes(&attr);
  return st == PSA_ERROR_DOES_NOT_EXIST ? 0 : -1;
}

static psa_key_attributes_t attributes(psa_key_id_t id) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_id(&attr, id);
  psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                                  PSA_KEY_PERSISTENCE_DEFAULT,
                                  SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attr, 256);
  /* Export is needed for a later recipient-encrypted transfer. No firmware
   * command exports it; the future transfer handler must encrypt before emit. */
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  return attr;
}

int scope_key_public(enum scope_key_kind scope, uint8_t public_key[65]) {
  psa_key_id_t id = slot(scope);
  size_t n = 0;
  if (!id || !public_key) return -1;
  if (psa_export_public_key(id, public_key, 65, &n) != PSA_SUCCESS ||
      n != 65 || public_key[0] != 0x04) {
    memset(public_key, 0, 65);
    return -1;
  }
  return 0;
}

int scope_key_export_for_transfer(enum scope_key_kind scope,
                                  uint8_t private_key[32]) {
  psa_key_id_t id = slot(scope);
  size_t n = 0;
  if (!private_key) return -1;
  memset(private_key, 0, 32);
  if (!id || psa_export_key(id, private_key, 32, &n) != PSA_SUCCESS || n != 32) {
    memset(private_key, 0, 32);
    return -1;
  }
  return 0;
}

int scope_key_create(enum scope_key_kind scope, uint8_t public_key[65]) {
  psa_key_id_t id = slot(scope), generated = 0;
  if (!id || !public_key || absent(id)) return -1;
  psa_key_attributes_t attr = attributes(id);
  psa_status_t st = psa_generate_key(&attr, &generated);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) return -1;
  if (generated != id) {
    if (generated) psa_destroy_key(generated);
    return -1;
  }
  if (scope_key_public(scope, public_key)) {
    /* A failed public-key export must not leave an unusable committed slot. */
    psa_destroy_key(id);
    return -1;
  }
  return 0;
}

int scope_key_import(enum scope_key_kind scope, const uint8_t private_key[32],
                     const uint8_t expected_public_key[65]) {
  psa_key_id_t id = slot(scope), imported = 0;
  uint8_t public_key[65];
  if (!id || !private_key || !expected_public_key ||
      expected_public_key[0] != 0x04 || absent(id)) return -1;
  psa_key_attributes_t attr = attributes(id);
  psa_status_t st = psa_import_key(&attr, private_key, 32, &imported);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) return -1;
  if (imported != id) {
    if (imported) psa_destroy_key(imported);
    return -1;
  }
  if (scope_key_public(scope, public_key) ||
      memcmp(public_key, expected_public_key, 65)) {
    psa_destroy_key(id);
    memset(public_key, 0, sizeof public_key);
    return -1;
  }
  memset(public_key, 0, sizeof public_key);
  return 0;
}

int scope_keys_sign_graffiti(const uint8_t expected_category_public_key[65],
                            const uint8_t expected_overall_public_key[65],
                            const uint8_t category_scope[32],
                            const uint8_t *suffix, size_t suffix_len,
                            uint8_t category_sig[64], uint8_t overall_sig[64]) {
  uint8_t category_pub[65], overall_pub[65];
  if (!category_sig || !overall_sig) return -1;
  memset(category_sig, 0, 64);
  memset(overall_sig, 0, 64);
  if (!expected_category_public_key || !expected_overall_public_key ||
      !category_scope) return -1;
  if (scope_key_public(SCOPE_KEY_CATEGORY, category_pub) ||
      scope_key_public(SCOPE_KEY_OVERALL, overall_pub)) return -1;
  int match = !memcmp(category_pub, expected_category_public_key, 65) &&
              !memcmp(overall_pub, expected_overall_public_key, 65) &&
              memcmp(category_pub, overall_pub, 65) != 0;
  memset(category_pub, 0, sizeof category_pub);
  memset(overall_pub, 0, sizeof overall_pub);
  if (!match) return -1;
  return application_sign_graffiti(CATEGORY_KEY_ID, OVERALL_KEY_ID,
                                   category_scope, suffix,
                                   suffix_len, category_sig, overall_sig);
}
