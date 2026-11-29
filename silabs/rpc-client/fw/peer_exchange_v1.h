#ifndef SILABS_PEER_EXCHANGE_V1_H
#define SILABS_PEER_EXCHANGE_V1_H
#include <stddef.h>
#include <stdint.h>
#include "scope_seed_transfer.h"

/* Retained admitted identity, directed peer decisions and policy-gated scope
 * custody for the frozen v1 protocol. Every function returns NULL on success
 * or a static rejection reason. The serial host is an untrusted courier: it
 * supplies member IDs, transcripts and peer keys, and each is checked against
 * DemoV1 state that the chip reads itself through `eth_call`. */
#define PX_SESSIONS 4u
#define PX_PREPARED_LEN (32u + 32u + 65u + 32u)
typedef struct {
  /* eth_call `data` without `to` at block tag "latest"/"finalized", or at the
   * canonical block `hash` when it is non-NULL. */
  int (*eth_call)(void *ctx, const char *tag, const uint8_t *hash,
                  const uint8_t *data, size_t n, uint8_t *out, size_t cap,
                  size_t *out_len);
  uint64_t (*ms)(void *ctx);
  void *ctx;
} px_env;

/* New P-256 identity. Replaces (renews) any previous identity and sessions. */
const char *px_identity_renew(uint8_t public_key[65]);
/* Join/Claim preflight; Request.sessionKeyHash must name the retained key and
 * validUntil must lie in (latest block time, latest + 60]. */
const char *px_admission(const px_env *e, const uint8_t *request, size_t n,
                         const uint8_t signer[65], const uint8_t signature[64],
                         uint8_t context[32]);
/* Out: session id, challenge, ephemeral P-256 point, member (as supplied). */
const char *px_prepare(const px_env *e, const uint8_t member[32],
                       uint8_t out[PX_PREPARED_LEN]);
const char *px_propose(const px_env *e, const uint8_t session[32],
                       const uint8_t transcript[520], const uint8_t *peer_key,
                       size_t peer_len, uint8_t hash[32], uint8_t signature[64]);
const char *px_accept(const px_env *e, const uint8_t session[32],
                      const uint8_t transcript[520], const uint8_t *peer_key,
                      size_t peer_len, const uint8_t *peer_signature,
                      size_t signature_len, uint8_t hash[32],
                      uint8_t signature[64], uint8_t acceptance[64]);
/* Seals only after the recipient's acceptance verifies; signs the 126-byte
 * donor parcel receipt. An exact retry returns the cached public result. */
const char *px_transfer(const px_env *e, const uint8_t transcript[520],
                        const uint8_t *acceptance, size_t acceptance_len,
                        uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN],
                        uint8_t digest[32], uint8_t parcel_signature[64]);
/* Verifies the donor parcel receipt over our own acceptance before import;
 * records SHA-256(envelope) as the only digest a Receipt request may carry. */
const char *px_receive(const px_env *e, const uint8_t transcript[520],
                       const uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN],
                       const uint8_t *parcel_signature, size_t parcel_len,
                       uint8_t digest[32]);
const char *px_bootstrap(const px_env *e, const uint8_t member[32],
                         const uint8_t scope[32], uint8_t custody[65],
                         uint8_t application[65]);
/* Bootstrap/Receipt Request: custody signs context, application key signs the
 * possession graffiti. The caller then asks the SE to attest `context`. */
const char *px_scope_action(const px_env *e, const uint8_t member[32],
                            const uint8_t *request, size_t n,
                            const uint8_t signer[65],
                            const uint8_t signature[64], uint8_t context[32],
                            uint8_t custody_signature[64],
                            uint8_t application_signature[64]);
const char *px_graffiti(const px_env *e, const uint8_t member[32],
                        const uint8_t *suffix, size_t n,
                        uint8_t category_signature[64],
                        uint8_t overall_signature[64]);
#endif
