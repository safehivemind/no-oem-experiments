#include "scope_seed_v1.h"
#include "policy.h"
#include "psa/crypto.h"
#include <string.h>

static const uint8_t order[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
    0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51};
static const uint8_t info_prefix[] = "No-OEM scope seed derive v1/";
static int zero(const uint8_t *p, size_t n) {
  uint8_t bits = 0;
  for (size_t i = 0; i < n; i++) bits |= p[i];
  return bits == 0;
}
static void wipe(void *p, size_t n) {
  volatile uint8_t *v = p;
  while (n--) *v++ = 0;
}
static int sha(const uint8_t *p, size_t n, uint8_t out[32]) {
  size_t used = 0;
  return psa_hash_compute(PSA_ALG_SHA_256,p,n,out,32,&used) == PSA_SUCCESS
      && used == 32 ? 0 : -1;
}
static int hmac(const uint8_t key[32], const uint8_t *message, size_t n,
                uint8_t out[32]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t id = 0;
  size_t used = 0;
  psa_set_key_type(&a, PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&a, 256);
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&a, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_status_t st = psa_import_key(&a,key,32,&id);
  psa_reset_key_attributes(&a);
  if (st != PSA_SUCCESS) return -1;
  st = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), message,n,out,32,&used);
  psa_destroy_key(id);
  return st == PSA_SUCCESS && used == 32 ? 0 : -1;
}

int scope_seed_v1_derive(const uint8_t seed[32], const uint8_t application[20],
                         const uint8_t scope[32], enum scope_seed_purpose purpose,
                         uint8_t scalar[32], uint8_t public_key[65]) {
  uint8_t context[92] = {0}, salt[32], prk[32], info[64] = {0};
  const uint8_t *purpose_text;
  size_t purpose_len, info_len, pub_len = 0;
  psa_key_id_t id = 0;
  int rc = -1;
  if (!seed || !application || !scope || !scalar || !public_key ||
      zero(seed,32) || !((purpose == SCOPE_SEED_CUSTODY) ||
                         (purpose == SCOPE_SEED_APPLICATION))) return -1;
  memset(scalar,0,32); memset(public_key,0,65);
  purpose_text = purpose == SCOPE_SEED_CUSTODY ? (const uint8_t *)"custody" :
                  (const uint8_t *)"application";
  purpose_len = strlen((const char *)purpose_text);
  memcpy(context+29, "\xaa\x36\xa7",3);
  memcpy(context+32,application,20);
  memcpy(context+52,scope,32);
  context[91]=1;
  if (sha(context,sizeof context,salt) || hmac(salt,seed,32,prk)) goto out;
  memcpy(info,info_prefix,sizeof info_prefix - 1);
  memcpy(info + sizeof info_prefix - 1,purpose_text,purpose_len);
  info_len = sizeof info_prefix - 1 + purpose_len;
  for (unsigned counter=0;counter<256;counter++) {
    info[info_len]=(uint8_t)counter;
    info[info_len+1]=1; /* HKDF-Expand block counter */
    if (hmac(prk,info,info_len+2,scalar)) goto out;
    if (!zero(scalar,32) && memcmp(scalar,order,32)<0) break;
    if (counter==255) goto out;
  }
  psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&a,PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a,256);
  psa_set_key_usage_flags(&a,PSA_KEY_USAGE_SIGN_HASH);
  psa_set_key_algorithm(&a,PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st=psa_import_key(&a,scalar,32,&id);
  psa_reset_key_attributes(&a);
  if (st != PSA_SUCCESS) goto out;
  if (psa_export_public_key(id,public_key,65,&pub_len) != PSA_SUCCESS ||
      pub_len != 65 || public_key[0] != 4) goto out;
  rc=0;
out:
  if (id) psa_destroy_key(id);
  wipe(context,sizeof context);wipe(salt,sizeof salt);wipe(prk,sizeof prk);
  wipe(info,sizeof info);
  if (rc) { wipe(scalar,32);memset(public_key,0,65); }
  return rc;
}
