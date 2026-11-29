/* SPDX-License-Identifier: MIT */
#ifndef CHIP_CONSENSUS_H
#define CHIP_CONSENSUS_H
#include <stddef.h>
#include <stdint.h>
#include "bls_verify.h"
typedef struct {
  bls_committee current, next;
  uint8_t next_root[32], finalized_root[32], execution_state_root[32];
  uint64_t finalized_slot, execution_block;
  int initialized, next_known, execution_known;
} lc_store;
/* Immutable network/checkpoint configuration is supplied by firmware, not wire. */
typedef struct { uint8_t checkpoint[32],genesis[32]; } lc_config;
int lc_bootstrap(lc_store *,const lc_config *,const uint8_t *,size_t,uint64_t);
int lc_update(lc_store *,const lc_config *,const uint8_t *,size_t,uint64_t);
const char *lc_error(int);
#endif
