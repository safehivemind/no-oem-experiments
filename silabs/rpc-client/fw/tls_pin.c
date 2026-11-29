#include "tls_pin.h"
#include "policy.h"
#include "protocol.h"
#include "psa/crypto.h"
#include <string.h>

int tls_pin_leaf(const mbedtls_x509_crt *leaf) {
  uint8_t want[32], got[32];
  size_t n = 0;
  return !leaf || rpc_unhex(RPC_LEAF_SPKI_SHA256, 64, want, 32) != 32 ||
         psa_hash_compute(PSA_ALG_SHA_256, leaf->pk_raw.p, leaf->pk_raw.len, got, 32,
                          &n) != PSA_SUCCESS ||
         n != 32 || memcmp(want, got, 32) ? -1 : 0;
}
