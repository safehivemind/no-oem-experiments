#ifndef SILABS_SCOPE_SEED_V1_H
#define SILABS_SCOPE_SEED_V1_H
#include <stdint.h>

enum scope_seed_purpose { SCOPE_SEED_CUSTODY = 1, SCOPE_SEED_APPLICATION = 2 };
/* Deterministically derive a P-256 scalar/public point from the raw 32-byte
 * seed. Caller must keep the scalar inside approved code and wipe it. */
int scope_seed_v1_derive(const uint8_t seed[32], const uint8_t application[20],
                         const uint8_t scope[32], enum scope_seed_purpose purpose,
                         uint8_t scalar[32], uint8_t public_key[65]);
#endif
