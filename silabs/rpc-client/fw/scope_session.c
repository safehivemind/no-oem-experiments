#include "scope_session.h"
#include "sl_psa_values.h"
#include <string.h>

static const uint8_t transfer_info[] = "No-OEM scope-key transfer v1";

static void wipe(uint8_t *data, size_t n) {
  volatile uint8_t *p = data;
  while (n--) *p++ = 0;
}

static int nonzero(const uint8_t digest[32]) {
  uint8_t seen = 0;
  for (size_t i = 0; i < 32; i++) seen |= digest[i];
  return seen != 0;
}

static int hmac32(const uint8_t key[32], const uint8_t *message, size_t n,
                  uint8_t out[32]) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t id = 0;
  size_t out_len = 0;
  psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_status_t st = psa_import_key(&attr, key, 32, &id);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) return -1;
  st = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), message, n,
                       out, 32, &out_len);
  psa_destroy_key(id);
  return st == PSA_SUCCESS && out_len == 32 ? 0 : -1;
}

static int create_ecdh_key(psa_key_id_t *id) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                                  PSA_KEY_PERSISTENCE_VOLATILE,
                                  SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
  psa_status_t st = psa_generate_key(&attr, id);
  psa_reset_key_attributes(&attr);
  return st == PSA_SUCCESS ? 0 : -1;
}

int scope_session_recipient_create(psa_key_id_t *private_key,
                                   uint8_t public_key[65]) {
  size_t n = 0;
  if (!private_key || !public_key) return -1;
  *private_key = 0;
  memset(public_key, 0, 65);
  if (create_ecdh_key(private_key)) return -1;
  if (psa_export_public_key(*private_key, public_key, 65, &n) != PSA_SUCCESS ||
      n != 65 || public_key[0] != 4) {
    psa_destroy_key(*private_key);
    *private_key = 0;
    memset(public_key, 0, 65);
    return -1;
  }
  return 0;
}

static int derive(psa_key_id_t own_key, const uint8_t peer_public_key[65],
                  const uint8_t transcript_digest[32], psa_key_id_t *aes_key) {
  uint8_t shared[32], prk[32], okm[32];
  uint8_t expand[sizeof transfer_info];
  size_t shared_len = 0;
  int rc = -1;
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  *aes_key = 0;
  if (!own_key || !peer_public_key || peer_public_key[0] != 4 ||
      !transcript_digest || !nonzero(transcript_digest)) return -1;
  if (psa_raw_key_agreement(PSA_ALG_ECDH, own_key, peer_public_key, 65,
                            shared, sizeof shared, &shared_len) != PSA_SUCCESS ||
      shared_len != 32) goto out;
  if (hmac32(transcript_digest, shared, 32, prk)) goto out;
  memcpy(expand, transfer_info, sizeof transfer_info - 1);
  expand[sizeof expand - 1] = 1;
  if (hmac32(prk, expand, sizeof expand, okm)) goto out;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_GCM);
  if (psa_import_key(&attr, okm, 32, aes_key) != PSA_SUCCESS) goto out;
  rc = 0;
out:
  psa_reset_key_attributes(&attr);
  wipe(shared, sizeof shared);
  wipe(prk, sizeof prk);
  wipe(okm, sizeof okm);
  if (rc) *aes_key = 0;
  return rc;
}

int scope_session_sender(const uint8_t recipient_public_key[65],
                         const uint8_t transcript_digest[32],
                         uint8_t ephemeral_public_key[65],
                         psa_key_id_t *aes_key) {
  psa_key_id_t ephemeral = 0;
  size_t n = 0;
  int rc = -1;
  if (!recipient_public_key || !transcript_digest || !ephemeral_public_key ||
      !aes_key) return -1;
  *aes_key = 0;
  memset(ephemeral_public_key, 0, 65);
  if (!nonzero(transcript_digest) || create_ecdh_key(&ephemeral)) return -1;
  if (psa_export_public_key(ephemeral, ephemeral_public_key, 65, &n) !=
          PSA_SUCCESS ||
      n != 65 || ephemeral_public_key[0] != 4) goto out;
  rc = derive(ephemeral, recipient_public_key, transcript_digest, aes_key);
out:
  psa_destroy_key(ephemeral);
  if (rc) memset(ephemeral_public_key, 0, 65);
  return rc;
}

int scope_session_receiver(psa_key_id_t recipient_private_key,
                           const uint8_t ephemeral_public_key[65],
                           const uint8_t transcript_digest[32],
                           psa_key_id_t *aes_key) {
  if (!aes_key) return -1;
  return derive(recipient_private_key, ephemeral_public_key,
                transcript_digest, aes_key);
}
