#include "application_v1.h"
#include "policy.h"
#include "protocol.h"
#include "psa/crypto.h"
#include <string.h>

static const uint8_t context_domain[] = "NO_OEM_APPLICATION_V1";
static const uint8_t graffiti_domain[] = "No-OEM Graffiti v1";
static const uint8_t possession_prefix[] = "No-OEM Graffiti: key possession ";
static const uint8_t graffiti_prefix[] = "No-OEM Graffiti: ";

static int zero(const uint8_t *p, size_t n) {
  uint8_t bits = 0;
  for (size_t i = 0; i < n; i++) bits |= p[i];
  return bits == 0;
}
static int word_u64(const uint8_t *p, uint64_t *v) {
  if (!zero(p, 24)) return -1;
  *v = 0;
  for (size_t i = 24; i < 32; i++) *v = (*v << 8) | p[i];
  return 0;
}
static void put_u64(uint8_t *p, uint64_t v) {
  for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static int hash(const uint8_t *p, size_t n, uint8_t out[32]) {
  size_t actual = 0;
  return psa_hash_compute(PSA_ALG_SHA_256, p, n, out, 32, &actual) == PSA_SUCCESS
      && actual == 32 ? 0 : -1;
}

int application_v1_context_hash(const uint8_t application[20],
                                const uint8_t *request, size_t request_len,
                                uint8_t out[32]) {
  /* abi.encode(string,uint256,address,Request): 17 head words and two tail
   * words. No variable-length request fields or alternative ABI layouts. */
  uint8_t abi[19 * 32] = {0};
  uint64_t action, valid_until, epoch;
  if (!application || !request || !out || request_len != APPLICATION_V1_REQUEST_LEN ||
      zero(application, 20) || word_u64(request, &action) || action > 3 ||
      zero(request + 32, 32) || !zero(request + 64, 12) ||
      zero(request + 76, 20) || !zero(request + 96, 12) ||
      zero(request + 108, 20) || zero(request + 128, 32) ||
      word_u64(request + 192, &valid_until) || !valid_until ||
      word_u64(request + 256, &epoch) || epoch != 1)
    return -1;
  if (action <= 1 && (!zero(request + 224, 32) ||
                      !zero(request + 288, 5 * 32))) return -1;
  put_u64(abi + 24, 17 * 32);
  put_u64(abi + 32 + 24, RPC_CHAIN_ID);
  memcpy(abi + 64 + 12, application, 20);
  memcpy(abi + 96, request, APPLICATION_V1_REQUEST_LEN);
  put_u64(abi + 17 * 32 + 24, sizeof context_domain - 1);
  memcpy(abi + 18 * 32, context_domain, sizeof context_domain - 1);
  rpc_keccak(abi, sizeof abi, out);
  return 0;
}

int application_v1_pinned_context_hash(const uint8_t *request,
                                       size_t request_len, uint8_t out[32]) {
  uint8_t application[20];
  if (rpc_unhex(RPC_APPLICATION, 40, application, sizeof application) != 20)
    return -1;
  return application_v1_context_hash(application, request, request_len, out);
}

int application_v1_possession_message(const uint8_t context[32],
                                      uint8_t out[96]) {
  static const char hex[] = "0123456789abcdef";
  if (!context || !out || sizeof possession_prefix - 1 != 32) return -1;
  memcpy(out, possession_prefix, 32);
  for (size_t i = 0; i < 32; i++) {
    out[32 + 2 * i] = (uint8_t)hex[context[i] >> 4];
    out[33 + 2 * i] = (uint8_t)hex[context[i] & 15];
  }
  return 0;
}

int application_v1_graffiti_digest(const uint8_t application[20],
                                   const uint8_t scope[32], uint64_t epoch,
                                   const uint8_t *raw, size_t raw_len,
                                   uint8_t out[32]) {
  uint8_t inner[32], preimage[(sizeof graffiti_domain - 1) + 32 + 20 + 32 + 8 + 32];
  size_t p = 0;
  if (!application || !scope || !raw || !out || epoch != 1 ||
      raw_len < sizeof graffiti_prefix - 1 ||
      memcmp(raw, graffiti_prefix, sizeof graffiti_prefix - 1) ||
      hash(raw, raw_len, inner)) return -1;
  memcpy(preimage + p, graffiti_domain, sizeof graffiti_domain - 1);
  p += sizeof graffiti_domain - 1;
  memset(preimage + p, 0, 32);
  put_u64(preimage + p + 24, RPC_CHAIN_ID);
  p += 32;
  memcpy(preimage + p, application, 20); p += 20;
  memcpy(preimage + p, scope, 32); p += 32;
  put_u64(preimage + p, epoch); p += 8;
  memcpy(preimage + p, inner, 32); p += 32;
  int rc = hash(preimage, p, out);
  memset(inner, 0, sizeof inner);
  memset(preimage, 0, sizeof preimage);
  return rc;
}
