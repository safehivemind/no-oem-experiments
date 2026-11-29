#include "scope_selftest.h"
#include "scope_session.h"
#include "scope_custody_v1.h"
#include "application_sign.h"
#include "sl_psa_values.h"
#include <string.h>

static void wipe(uint8_t *data, size_t n) {
  volatile uint8_t *p = data;
  while (n--) *p++ = 0;
}

static int generate_wrapped_signer(psa_key_id_t *id, uint8_t public_key[65]) {
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  size_t public_len = 0;
  psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                                  PSA_KEY_PERSISTENCE_VOLATILE,
                                  SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st = psa_generate_key(&attr, id);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) return -1;
  if (psa_export_public_key(*id, public_key, 65, &public_len) != PSA_SUCCESS ||
      public_len != 65 || public_key[0] != 4) return -1;
  return 0;
}

static int signing_selftest(void) {
  psa_key_id_t category = 0, overall = 0;
  uint8_t category_pub[65], overall_pub[65], private_key[32];
  uint8_t category_sig[64], overall_sig[64];
  size_t private_len = 0;
  int rc = -1;
  if (generate_wrapped_signer(&category, category_pub) ||
      generate_wrapped_signer(&overall, overall_pub)) goto out;
  if (!memcmp(category_pub, overall_pub, 65)) goto out;
  if (psa_export_key(category, private_key, sizeof private_key,
                     &private_len) != PSA_SUCCESS || private_len != 32)
    goto out;
  static const uint8_t test_scope[32] = {1};
  if (application_sign_graffiti(category, overall, test_scope,
                                (const uint8_t *)"selftest", 8,
                                category_sig, overall_sig)) goto out;
  rc = 0;
out:
  if (category) psa_destroy_key(category);
  if (overall) psa_destroy_key(overall);
  wipe(private_key, sizeof private_key);
  wipe(category_sig, sizeof category_sig);
  wipe(overall_sig, sizeof overall_sig);
  return rc;
}

int scope_crypto_selftest(void) {
  static const uint8_t digest[32] = {
      0x6e,0x6f,0x2d,0x6f,0x65,0x6d,0x2d,0x73,
      0x63,0x6f,0x70,0x65,0x2d,0x74,0x65,0x73,
      0x74,0x2d,0x63,0x6f,0x6e,0x74,0x65,0x78,
      0x74,0x2d,0x76,0x31,0x00,0x00,0x01,0x02};
  uint8_t recipient_pub[65], ephemeral_pub[65], nonce[12];
  uint8_t plain[32], opened[32], cipher[48];
  psa_key_id_t recipient = 0, sender_aes = 0, receiver_aes = 0;
  size_t cipher_len = 0, opened_len = 0;
  int rc = -1;
  if (scope_session_recipient_create(&recipient, recipient_pub)) goto out;
  if (scope_session_sender(recipient_pub, digest, ephemeral_pub, &sender_aes))
    goto out;
  if (scope_session_receiver(recipient, ephemeral_pub, digest, &receiver_aes))
    goto out;
  if (psa_generate_random(nonce, sizeof nonce) != PSA_SUCCESS ||
      psa_generate_random(plain, sizeof plain) != PSA_SUCCESS) goto out;
  if (psa_aead_encrypt(sender_aes, PSA_ALG_GCM, nonce, sizeof nonce,
                       digest, sizeof digest, plain, sizeof plain,
                       cipher, sizeof cipher, &cipher_len) != PSA_SUCCESS ||
      cipher_len != sizeof cipher) goto out;
  if (psa_aead_decrypt(receiver_aes, PSA_ALG_GCM, nonce, sizeof nonce,
                       digest, sizeof digest, cipher, sizeof cipher,
                       opened, sizeof opened, &opened_len) != PSA_SUCCESS ||
      opened_len != sizeof opened || memcmp(plain, opened, sizeof plain))
    goto out;
  cipher[0] ^= 1;
  if (psa_aead_decrypt(receiver_aes, PSA_ALG_GCM, nonce, sizeof nonce,
                       digest, sizeof digest, cipher, sizeof cipher,
                       opened, sizeof opened, &opened_len) == PSA_SUCCESS)
    goto out;
  if (signing_selftest()) goto out;
  int custody_status = scope_custody_v1_selftest();
  if (custody_status) { rc = 10 + custody_status; goto out; }
  rc = 0;
out:
  if (sender_aes) psa_destroy_key(sender_aes);
  if (receiver_aes) psa_destroy_key(receiver_aes);
  if (recipient) psa_destroy_key(recipient);
  wipe(plain, sizeof plain);
  wipe(opened, sizeof opened);
  wipe(cipher, sizeof cipher);
  return rc;
}
