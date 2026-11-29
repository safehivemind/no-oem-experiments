#include "scope_transfer.h"
#include "scope_session.h"
#include <string.h>

static void wipe_secret(uint8_t *data, size_t n) {
  volatile uint8_t *p = data;
  while (n--) *p++ = 0;
}

static int nonzero_digest(const uint8_t digest[32]) {
  uint8_t seen = 0;
  for (size_t i = 0; i < 32; i++) seen |= digest[i];
  return seen != 0;
}

int scope_transfer_seal(enum scope_key_kind scope, psa_key_id_t session_key,
                        const uint8_t aad_digest[32],
                        uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                        uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN]) {
  uint8_t secret[32];
  size_t ciphertext_len = 0;
  int rc = -1;
  if (!nonce || !ciphertext) return -1;
  memset(nonce, 0, SCOPE_TRANSFER_NONCE_LEN);
  memset(ciphertext, 0, SCOPE_TRANSFER_CIPHERTEXT_LEN);
  if (!session_key || !aad_digest || !nonzero_digest(aad_digest) ||
      scope_key_export_for_transfer(scope, secret))
    return -1;
  if (psa_generate_random(nonce, SCOPE_TRANSFER_NONCE_LEN) != PSA_SUCCESS)
    goto out;
  if (psa_aead_encrypt(session_key, PSA_ALG_GCM, nonce,
                       SCOPE_TRANSFER_NONCE_LEN, aad_digest, 32,
                       secret, sizeof secret, ciphertext,
                       SCOPE_TRANSFER_CIPHERTEXT_LEN, &ciphertext_len) !=
          PSA_SUCCESS ||
      ciphertext_len != SCOPE_TRANSFER_CIPHERTEXT_LEN)
    goto out;
  rc = 0;
out:
  wipe_secret(secret, sizeof secret);
  if (rc) {
    memset(nonce, 0, SCOPE_TRANSFER_NONCE_LEN);
    memset(ciphertext, 0, SCOPE_TRANSFER_CIPHERTEXT_LEN);
  }
  return rc;
}

int scope_transfer_open(enum scope_key_kind scope, psa_key_id_t session_key,
                        const uint8_t aad_digest[32],
                        const uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                        const uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN],
                        const uint8_t expected_public_key[65]) {
  uint8_t secret[32];
  size_t secret_len = 0;
  int rc = -1;
  if (!session_key || !aad_digest || !nonce || !ciphertext ||
      !expected_public_key || !nonzero_digest(aad_digest)) return -1;
  if (psa_aead_decrypt(session_key, PSA_ALG_GCM, nonce,
                       SCOPE_TRANSFER_NONCE_LEN, aad_digest, 32,
                       ciphertext, SCOPE_TRANSFER_CIPHERTEXT_LEN,
                       secret, sizeof secret, &secret_len) != PSA_SUCCESS ||
      secret_len != 32) goto out;
  rc = scope_key_import(scope, secret, expected_public_key);
out:
  wipe_secret(secret, sizeof secret);
  return rc;
}

int scope_transfer_seal_ecdh(enum scope_key_kind scope,
                             const uint8_t recipient_public_key[65],
                             const uint8_t transcript_digest[32],
                             uint8_t ephemeral_public_key[65],
                             uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                             uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN]) {
  psa_key_id_t aes_key = 0;
  if (!ephemeral_public_key || !nonce || !ciphertext) return -1;
  memset(ephemeral_public_key, 0, 65);
  memset(nonce, 0, SCOPE_TRANSFER_NONCE_LEN);
  memset(ciphertext, 0, SCOPE_TRANSFER_CIPHERTEXT_LEN);
  if (scope_session_sender(recipient_public_key, transcript_digest,
                           ephemeral_public_key, &aes_key)) return -1;
  int rc = scope_transfer_seal(scope, aes_key, transcript_digest,
                               nonce, ciphertext);
  psa_destroy_key(aes_key);
  if (rc) memset(ephemeral_public_key, 0, 65);
  return rc;
}

int scope_transfer_open_ecdh(enum scope_key_kind scope,
                             psa_key_id_t recipient_private_key,
                             const uint8_t ephemeral_public_key[65],
                             const uint8_t transcript_digest[32],
                             const uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                             const uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN],
                             const uint8_t expected_public_key[65]) {
  psa_key_id_t aes_key = 0;
  if (scope_session_receiver(recipient_private_key, ephemeral_public_key,
                             transcript_digest, &aes_key)) return -1;
  int rc = scope_transfer_open(scope, aes_key, transcript_digest, nonce,
                               ciphertext, expected_public_key);
  psa_destroy_key(aes_key);
  return rc;
}
