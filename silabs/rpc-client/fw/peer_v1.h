#ifndef SILABS_PEER_V1_H
#define SILABS_PEER_V1_H
#include <stddef.h>
#include <stdint.h>
#define PEER_V1_TRANSCRIPT_LEN 520u
/* Parses the frozen 520-byte transcript, including both P-256 points. This
 * codec alone does not authenticate either member or check policy finality. */
int peer_v1_hash(const uint8_t *transcript, size_t n,
                 const uint8_t expected_application[20], uint8_t out[32]);
/* Signature math only. The caller must bind `public_key` to verified platform
 * evidence and check recipient, challenge, replay and finalized policy. */
int peer_v1_verify_identity(const uint8_t *transcript, size_t n,
                            const uint8_t expected_application[20],
                            const uint8_t public_key[65],
                            int secp256k1, const uint8_t signature[64]);
#endif
