#ifndef SILABS_SCOPE_CUSTODY_V1_H
#define SILABS_SCOPE_CUSTODY_V1_H
#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"
#include "scope_seed_transfer.h"

/* One nonzero category scope and the zero overall scope can be held by this
 * prototype. Public commitments must come from authenticated DemoV1 policy. */
int scope_custody_v1_bootstrap(const uint8_t scope[32],
                               uint8_t custody_public[65],
                               uint8_t application_public[65]);
int scope_custody_v1_import(const uint8_t scope[32], const uint8_t seed[32],
                            const uint8_t expected_custody[65],
                            const uint8_t expected_application[65]);
int scope_custody_v1_export(const uint8_t scope[32],
                            const uint8_t expected_custody[65],
                            const uint8_t expected_application[65],
                            uint8_t seed[32]);
/* Internal transfer calls. The caller must first authenticate the signed
 * transcript, both members, scope authorization and on-chain commitments. */
int scope_custody_v1_seal(const uint8_t scope[32],
                          const uint8_t expected_custody[65],
                          const uint8_t expected_application[65],
                          psa_key_id_t sender_private,
                          const uint8_t sender_ephemeral_public[65],
                          const uint8_t recipient_ephemeral_public[65],
                          const uint8_t transcript_hash[32],
                          uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN]);
int scope_custody_v1_open(const uint8_t scope[32],
                          const uint8_t expected_custody[65],
                          const uint8_t expected_application[65],
                          psa_key_id_t recipient_private,
                          const uint8_t sender_ephemeral_public[65],
                          const uint8_t transcript_hash[32],
                          const uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN]);
int scope_custody_v1_possession(const uint8_t scope[32],
                                const uint8_t context[32],
                                const uint8_t expected_custody[65],
                                const uint8_t expected_application[65],
                                uint8_t custody_signature[64],
                                uint8_t application_signature[64]);
int scope_custody_v1_graffiti(const uint8_t category_scope[32],
                              const uint8_t expected_category_custody[65],
                              const uint8_t expected_category_application[65],
                              const uint8_t expected_overall_custody[65],
                              const uint8_t expected_overall_application[65],
                              const uint8_t *suffix, size_t suffix_len,
                              uint8_t category_signature[64],
                              uint8_t overall_signature[64]);
/* Public keys of an installed scope; -1 if the scope is not installed. */
int scope_custody_v1_public(const uint8_t scope[32], uint8_t custody[65],
                            uint8_t application[65]);
/* Destroys an installed scope. Only for a seed that differs from the chain's
 * committed scope keys, which can therefore never be used. */
int scope_custody_v1_discard(const uint8_t scope[32]);
/* Read-only diagnostic of prototype slot occupancy and key consistency. */
int scope_custody_v1_selftest(void);
#endif
