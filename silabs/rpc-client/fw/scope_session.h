#ifndef SILABS_SCOPE_SESSION_H
#define SILABS_SCOPE_SESSION_H

#include "psa/crypto.h"
#include <stdint.h>

/* Provisional P-256 ECDH + HKDF-SHA256 session key, matching Pixel's current
 * ScopeKeyEnvelope KDF. The 32-byte transcript digest must come from the
 * authenticated peer protocol, including recipient/scope/epoch binding. */
int scope_session_recipient_create(psa_key_id_t *private_key,
                                   uint8_t public_key[65]);
int scope_session_sender(const uint8_t recipient_public_key[65],
                         const uint8_t transcript_digest[32],
                         uint8_t ephemeral_public_key[65],
                         psa_key_id_t *aes_key);
int scope_session_receiver(psa_key_id_t recipient_private_key,
                           const uint8_t ephemeral_public_key[65],
                           const uint8_t transcript_digest[32],
                           psa_key_id_t *aes_key);

#endif
