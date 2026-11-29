#include "application_sign.h"
#include "application_v1.h"
#include "graffiti.h"
#include "policy.h"
#include "protocol.h"
#include <string.h>

int application_sign_graffiti(psa_key_id_t category_key,
                              psa_key_id_t overall_key,
                              const uint8_t category_scope[32],
                              const uint8_t *suffix, size_t suffix_len,
                              uint8_t category_sig[64],
                              uint8_t overall_sig[64]) {
  uint8_t message[GRAFFITI_PREFIX_LEN + GRAFFITI_MAX_SUFFIX];
  uint8_t digest[32], application[20], overall_scope[32] = {0};
  size_t message_len = 0, category_len = 0, overall_len = 0;
  int rc = -1;
  if (category_sig) memset(category_sig, 0, 64);
  if (overall_sig) memset(overall_sig, 0, 64);
  if (!category_key || !overall_key || category_key == overall_key ||
      !category_sig || !overall_sig || category_sig == overall_sig ||
      !category_scope ||
      rpc_unhex(RPC_APPLICATION, 40, application, sizeof application) != 20 ||
      graffiti_message(suffix, suffix_len, message, sizeof message,
                       &message_len))
    return -1;
  if (application_v1_graffiti_digest(application, category_scope, 1,
                                     message, message_len, digest))
    goto out;
  if (psa_sign_hash(category_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest,
                    sizeof digest, category_sig, 64, &category_len) !=
          PSA_SUCCESS ||
      category_len != 64)
    goto out;
  if (application_v1_graffiti_digest(application, overall_scope, 1,
                                     message, message_len, digest))
    goto out;
  if (psa_sign_hash(overall_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest,
                    sizeof digest, overall_sig, 64, &overall_len) !=
          PSA_SUCCESS ||
      overall_len != 64)
    goto out;
  rc = 0;
out:
  if (rc) {
    memset(category_sig, 0, 64);
    memset(overall_sig, 0, 64);
  }
  memset(digest, 0, sizeof digest);
  memset(message, 0, sizeof message);
  return rc;
}
