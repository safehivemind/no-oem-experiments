/* SPDX-License-Identifier: MIT */
#ifndef CHIP_BLS_VERIFY_H
#define CHIP_BLS_VERIFY_H
#include <stdint.h>
#include "blst.h"
#define COMMITTEE_SIZE 512
typedef struct { blst_p1_affine keys[COMMITTEE_SIZE]; } bls_committee;
int bls_load(bls_committee *out, const uint8_t *compressed);
int bls_check(const bls_committee *committee, const uint8_t bits[64],
              const uint8_t signature[96], const uint8_t message[32]);
#endif
