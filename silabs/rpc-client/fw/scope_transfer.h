#ifndef SILABS_SCOPE_TRANSFER_H
#define SILABS_SCOPE_TRANSFER_H

#include "scope_keys.h"
#include "psa/crypto.h"

#define SCOPE_TRANSFER_NONCE_LEN 12u
#define SCOPE_TRANSFER_CIPHERTEXT_LEN 48u

/* AES-256-GCM envelope primitive. `session_key` must be an authenticated
 * recipient-specific PSA AES key from the peer protocol. `aad_digest` must
 * commit to recipient, scope, epoch and transcript under the shared codec.
 * This API does not derive or authenticate that key/context by itself. */
int scope_transfer_seal(enum scope_key_kind scope, psa_key_id_t session_key,
                        const uint8_t aad_digest[32],
                        uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                        uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN]);
int scope_transfer_open(enum scope_key_kind scope, psa_key_id_t session_key,
                        const uint8_t aad_digest[32],
                        const uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                        const uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN],
                        const uint8_t expected_public_key[65]);

/* Provisional end-to-end crypto helpers. The caller must first authenticate
 * the recipient ECDH key and transcript digest. Wire encoding is not frozen. */
int scope_transfer_seal_ecdh(enum scope_key_kind scope,
                             const uint8_t recipient_public_key[65],
                             const uint8_t transcript_digest[32],
                             uint8_t ephemeral_public_key[65],
                             uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                             uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN]);
int scope_transfer_open_ecdh(enum scope_key_kind scope,
                             psa_key_id_t recipient_private_key,
                             const uint8_t ephemeral_public_key[65],
                             const uint8_t transcript_digest[32],
                             const uint8_t nonce[SCOPE_TRANSFER_NONCE_LEN],
                             const uint8_t ciphertext[SCOPE_TRANSFER_CIPHERTEXT_LEN],
                             const uint8_t expected_public_key[65]);

#endif
