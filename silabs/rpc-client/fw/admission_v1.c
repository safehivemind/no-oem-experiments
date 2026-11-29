#include "admission_v1.h"
#include "protocol.h"
#include "psa/crypto.h"
#include <string.h>

static const uint8_t eth_prefix[] = "\x19" "Ethereum Signed Message:\n32";
static const uint8_t half_k1_order[32] = {
    0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0x5d,0x57,0x6e,0x73,0x57,0xa4,0x50,0x1d,
    0xdf,0xe9,0x2f,0x46,0x68,0x1b,0x20,0xa0};

static int zero(const uint8_t *p, size_t n) {
  uint8_t any = 0;
  for (size_t i = 0; i < n; i++) any |= p[i];
  return any == 0;
}

int admission_v1_validate(const uint8_t *request, size_t request_len,
                          const uint8_t session_public[65],
                          const uint8_t signer_public[65],
                          const uint8_t signature[64],
                          uint8_t context[32]) {
  uint8_t session_hash[32], signer_hash[32], message[sizeof eth_prefix - 1 + 32];
  uint8_t digest[32];
  psa_key_id_t key = 0;
  int rc = -1;
  if (!request || !session_public || !signer_public || !signature || !context ||
      request_len != APPLICATION_V1_REQUEST_LEN ||
      session_public[0] != 4 || signer_public[0] != 4 ||
      zero(signature, 32) || zero(signature + 32, 32) ||
      memcmp(signature + 32, half_k1_order, 32) > 0 ||
      application_v1_pinned_context_hash(request, request_len, context))
    return -1;
  rpc_keccak(session_public, 65, session_hash);
  if (memcmp(session_hash, request + 128, 32)) goto out;
  rpc_keccak(signer_public + 1, 64, signer_hash);
  if (memcmp(signer_hash + 12, request + 108, 20)) goto out;
  memcpy(message, eth_prefix, sizeof eth_prefix - 1);
  memcpy(message + sizeof eth_prefix - 1, context, 32);
  rpc_keccak(message, sizeof message, digest);
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_K1));
  psa_set_key_bits(&attr, 256);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
  psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st = psa_import_key(&attr, signer_public, 65, &key);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) goto out;
  if (psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32,
                      signature, 64) == PSA_SUCCESS) rc = 0;
out:
  if (key) psa_destroy_key(key);
  memset(message, 0, sizeof message);
  memset(digest, 0, sizeof digest);
  if (rc) memset(context, 0, 32);
  return rc;
}
