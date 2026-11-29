#ifndef SILABS_ADMISSION_V1_H
#define SILABS_ADMISSION_V1_H
#include <stddef.h>
#include <stdint.h>
#include "application_v1.h"

/* Checks a DemoV1 Request's pinned context, member-signer signature and
 * sessionKeyHash. Callers restrict the action. The contract still enforces
 * owner, nonce, expiry, category and adapter policy at execute(). */
int admission_v1_validate(const uint8_t *request, size_t request_len,
                          const uint8_t session_public[65],
                          const uint8_t signer_public[65],
                          const uint8_t signature[64],
                          uint8_t context[32]);
#endif
