#ifndef SILABS_SCOPE_SEED_TRANSFER_H
#define SILABS_SCOPE_SEED_TRANSFER_H
#include <stdint.h>
#include "psa/crypto.h"
#define SCOPE_SEED_ENVELOPE_LEN 60u
/* Caller must authenticate the v1 signed transcript, recipient, scope and
 * commitments before transfer or import. Envelope is nonce12|cipher32|tag16. */
int scope_seed_transfer_seal(psa_key_id_t sender_private,
                             const uint8_t sender_ephemeral_public[65],
                             const uint8_t seed[32],
                             const uint8_t recipient_public[65],
                             const uint8_t transcript_hash[32],
                             uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN]);
int scope_seed_transfer_open(psa_key_id_t recipient_private,
                             const uint8_t sender_ephemeral_public[65],
                             const uint8_t transcript_hash[32],
                             const uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN],
                             uint8_t seed[32]);
#endif
