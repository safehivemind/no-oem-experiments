#ifndef SILABS_APPLICATION_V1_H
#define SILABS_APPLICATION_V1_H
#include <stddef.h>
#include <stdint.h>

#define APPLICATION_V1_REQUEST_LEN 448u

/* Request is DemoV1.Request's canonical 14-word static ABI encoding. */
int application_v1_context_hash(const uint8_t application[20],
                                const uint8_t *request, size_t request_len,
                                uint8_t out[32]);
int application_v1_pinned_context_hash(const uint8_t *request,
                                       size_t request_len, uint8_t out[32]);
int application_v1_possession_message(const uint8_t context[32],
                                      uint8_t out[96]);
int application_v1_graffiti_digest(const uint8_t application[20],
                                   const uint8_t scope[32], uint64_t epoch,
                                   const uint8_t *raw, size_t raw_len,
                                   uint8_t out[32]);
#endif
