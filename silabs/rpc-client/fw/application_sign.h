#ifndef SILABS_APPLICATION_SIGN_H
#define SILABS_APPLICATION_SIGN_H

#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"

/* Both keys sign the same constructed raw message under distinct v1 scopes.
 * The category key uses category_scope; the overall key uses all-zero scope. */
int application_sign_graffiti(psa_key_id_t category_key,
                              psa_key_id_t overall_key,
                              const uint8_t category_scope[32],
                              const uint8_t *suffix, size_t suffix_len,
                              uint8_t category_sig[64],
                              uint8_t overall_sig[64]);

#endif
