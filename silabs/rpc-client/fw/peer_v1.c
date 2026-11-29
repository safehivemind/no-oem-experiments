#include "peer_v1.h"
#include "policy.h"
#include "psa/crypto.h"
#include <string.h>

static const uint8_t domain[] = "No-OEM peer transcript v1";
static int zero(const uint8_t *p, size_t n) {
  uint8_t bits = 0;
  for (size_t i = 0; i < n; i++) bits |= p[i];
  return bits == 0;
}
static int point(const uint8_t p[65]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  if (p[0] != 4) return -1;
  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a, 256);
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
  psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st = psa_import_key(&a, p, 65, &key);
  psa_reset_key_attributes(&a);
  if (st != PSA_SUCCESS) return -1;
  psa_destroy_key(key);
  return 0;
}
int peer_v1_hash(const uint8_t *t, size_t n,
                 const uint8_t expected_application[20], uint8_t out[32]) {
  uint64_t epoch = 0;
  size_t actual = 0;
  if (!t || !expected_application || !out || n != PEER_V1_TRANSCRIPT_LEN ||
      memcmp(t, domain, sizeof domain - 1) ||
      !zero(t + 25, 29) || t[54] != 0xaa || t[55] != 0x36 ||
      t[56] != 0xa7 || /* 11155111 = 0xaa36a7 */
      memcmp(t + 57, expected_application, 20) ||
      zero(t + 77, 32) || !memcmp(t + 109, t + 141, 32) ||
      zero(t + 237, 32) || zero(t + 269, 32) ||
      zero(t + 431, 32) ||
      zero(t + 463, 8) || zero(t + 511, 8) ||
      (t[519] != 1 && t[519] != 2 && t[519] != 3)) return -1;
  if(point(t+301)||point(t+366))return -4;
  for (size_t i = 503; i < 511; i++) epoch = (epoch << 8) | t[i];
  if (epoch != 1) return -1;
  if (t[519] == 2 && !zero(t + 471, 32) &&
      (memcmp(t + 471, t + 173, 32) ||
       memcmp(t + 471, t + 205, 32))) return -1;
  return psa_hash_compute(PSA_ALG_SHA_256, t, n, out, 32, &actual) == PSA_SUCCESS
      && actual == 32 ? 0 : -1;
}
int peer_v1_verify_identity(const uint8_t *transcript,size_t n,
                            const uint8_t expected_application[20],
                            const uint8_t public_key[65],int secp256k1,
                            const uint8_t signature[64]) {
  uint8_t digest[32];
  psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key=0;
  if(!public_key||!signature||public_key[0]!=4||
     (secp256k1!=0&&secp256k1!=1))return -1;
  int hash_rc=peer_v1_hash(transcript,n,expected_application,digest);
  if(hash_rc)return hash_rc;
  psa_set_key_type(&a,PSA_KEY_TYPE_ECC_PUBLIC_KEY(
                      secp256k1?PSA_ECC_FAMILY_SECP_K1:PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a,256);
  psa_set_key_usage_flags(&a,PSA_KEY_USAGE_VERIFY_HASH);
  psa_set_key_algorithm(&a,PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st=psa_import_key(&a,public_key,65,&key);
  psa_reset_key_attributes(&a);
  if(st!=PSA_SUCCESS)return -2;
  st=psa_verify_hash(key,PSA_ALG_ECDSA(PSA_ALG_SHA_256),digest,32,
                     signature,64);
  psa_destroy_key(key);
  memset(digest,0,sizeof digest);
  return st==PSA_SUCCESS?0:-3;
}
