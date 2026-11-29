#ifndef SILABS_SCOPE_KEYS_H
#define SILABS_SCOPE_KEYS_H

#include <stddef.h>
#include <stdint.h>

enum scope_key_kind { SCOPE_KEY_CATEGORY = 1, SCOPE_KEY_OVERALL = 2 };

/* Fixed local slots for this prototype. Creation and import refuse to replace
 * an existing slot. The caller must authenticate transfer/epoch policy before
 * invoking import; no serial command exposes this function. */
int scope_key_create(enum scope_key_kind scope, uint8_t public_key[65]);
int scope_key_import(enum scope_key_kind scope, const uint8_t private_key[32],
                     const uint8_t expected_public_key[65]);
int scope_key_public(enum scope_key_kind scope, uint8_t public_key[65]);
/* Internal transfer primitive. Caller must immediately encrypt and clear the
 * returned private value. Never expose this function through a serial frame. */
int scope_key_export_for_transfer(enum scope_key_kind scope,
                                  uint8_t private_key[32]);
/* Expected public keys must come from an authenticated scope/epoch policy. */
int scope_keys_sign_graffiti(const uint8_t expected_category_public_key[65],
                            const uint8_t expected_overall_public_key[65],
                            const uint8_t category_scope[32],
                            const uint8_t *suffix, size_t suffix_len,
                            uint8_t category_sig[64], uint8_t overall_sig[64]);

#endif
