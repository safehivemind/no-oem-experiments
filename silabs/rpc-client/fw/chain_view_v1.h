#ifndef SILABS_CHAIN_VIEW_V1_H
#define SILABS_CHAIN_VIEW_V1_H
#include <stddef.h>
#include <stdint.h>

/* DemoV1 state at one block, as returned by SilabsPolicyReaderV1 through the
 * pinned TLS RPC. This trusts that RPC; it is not a consensus proof. */
#define CHAIN_VIEW_WORDS 47u
#define CHAIN_VIEW_LEN (CHAIN_VIEW_WORDS * 32u)
typedef struct {
  uint8_t owner[20], category[32], key_hash[32];
  uint8_t adapter[20], adapter_code[32], family[32], policy[32];
  uint64_t last_checked;
  uint8_t revoked, active, overall, enabled;
} chain_member;
typedef struct {
  uint8_t custody[65], application[65], custody_member[32], application_member[32];
  uint64_t epoch;
  uint8_t custody_committed, application_committed;
} chain_keys;
typedef struct {
  uint64_t number, timestamp;
  uint8_t codehash[32];
  uint8_t paused;
  chain_member local, peer;
  chain_keys scope, overall;
} chain_view;

/* eth_call data: reader creation code || abi.encode(app, local, peer, scope). */
size_t chain_view_call_len(void);
int chain_view_call(const uint8_t local[32], const uint8_t peer[32],
                    const uint8_t scope[32], uint8_t *out, size_t cap);
int chain_view_decode(const uint8_t *raw, size_t n, chain_view *out);
#endif
