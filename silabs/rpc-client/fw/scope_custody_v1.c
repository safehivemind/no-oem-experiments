#include "scope_custody_v1.h"
#include "application_sign.h"
#include "application_v1.h"
#include "policy.h"
#include "protocol.h"
#include "scope_seed_v1.h"
#include "sl_psa_values.h"
#include "psa/crypto.h"
#include <string.h>

enum { CATEGORY_SEED = 0x7120, OVERALL_SEED = 0x7121,
       CATEGORY_CUSTODY = 0x7130, OVERALL_CUSTODY = 0x7131,
       CATEGORY_APPLICATION = 0x7140, OVERALL_APPLICATION = 0x7141 };
typedef struct { psa_key_id_t seed, custody, application; } slots;
static void wipe(void *p,size_t n) { volatile uint8_t *v=p; while(n--) *v++=0; }
static int zero(const uint8_t *p,size_t n) {
  uint8_t any=0;for(size_t i=0;i<n;i++)any|=p[i];return any==0;
}
static slots select_slots(const uint8_t scope[32]) {
  if (zero(scope,32)) return (slots){OVERALL_SEED,OVERALL_CUSTODY,OVERALL_APPLICATION};
  return (slots){CATEGORY_SEED,CATEGORY_CUSTODY,CATEGORY_APPLICATION};
}
static int app_address(uint8_t out[20]) {
  return rpc_unhex(RPC_APPLICATION,40,out,20)==20?0:-1;
}
static int absent(psa_key_id_t id) {
  psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
  psa_status_t st=psa_get_key_attributes(id,&a);
  psa_reset_key_attributes(&a);
  return st==PSA_ERROR_DOES_NOT_EXIST||st==PSA_ERROR_INVALID_HANDLE;
}
static int import_seed(psa_key_id_t id,const uint8_t seed[32]) {
  psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t made=0;
  psa_set_key_id(&a,id);
  psa_set_key_lifetime(&a,PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                         PSA_KEY_PERSISTENCE_DEFAULT,SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&a,PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&a,256);
  psa_set_key_usage_flags(&a,PSA_KEY_USAGE_SIGN_MESSAGE|PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&a,PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_status_t st=psa_import_key(&a,seed,32,&made);
  psa_reset_key_attributes(&a);
  return st==PSA_SUCCESS&&made==id?0:-1;
}
static int import_signer(psa_key_id_t id,const uint8_t scalar[32]) {
  psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t made=0;
  psa_set_key_id(&a,id);
  psa_set_key_lifetime(&a,PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                         PSA_KEY_PERSISTENCE_DEFAULT,SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&a,PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a,256);
  psa_set_key_usage_flags(&a,PSA_KEY_USAGE_SIGN_HASH);
  psa_set_key_algorithm(&a,PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st=psa_import_key(&a,scalar,32,&made);
  psa_reset_key_attributes(&a);
  return st==PSA_SUCCESS&&made==id?0:-1;
}
static int key_public(psa_key_id_t id,uint8_t out[65]) {
  size_t n=0;
  return psa_export_public_key(id,out,65,&n)==PSA_SUCCESS&&n==65&&out[0]==4?0:-1;
}
static int install(const uint8_t scope[32],const uint8_t seed[32],
                   const uint8_t *want_custody,const uint8_t *want_application,
                   uint8_t custody_public[65],uint8_t application_public[65]) {
  uint8_t app[20],custody_scalar[32],application_scalar[32];
  uint8_t got[65];
  slots s=select_slots(scope);
  int rc=-1,have_custody=0,have_application=0,have_seed=0;
  if(!absent(s.seed)||!absent(s.custody)||!absent(s.application)||
     app_address(app)||
     scope_seed_v1_derive(seed,app,scope,SCOPE_SEED_CUSTODY,
                           custody_scalar,custody_public)||
     scope_seed_v1_derive(seed,app,scope,SCOPE_SEED_APPLICATION,
                           application_scalar,application_public)) goto out;
  if(!memcmp(custody_public,application_public,65) ||
     (want_custody&&memcmp(want_custody,custody_public,65))||
     (want_application&&memcmp(want_application,application_public,65))) goto out;
  if(import_signer(s.custody,custody_scalar)) goto out;
  have_custody=1;
  if(import_signer(s.application,application_scalar)) goto out;
  have_application=1;
  if(import_seed(s.seed,seed)) goto out;
  have_seed=1;
  if(key_public(s.custody,got)||memcmp(got,custody_public,65)||
     key_public(s.application,got)||memcmp(got,application_public,65)) goto out;
  rc=0;
out:
  wipe(custody_scalar,sizeof custody_scalar);
  wipe(application_scalar,sizeof application_scalar);
  wipe(got,sizeof got);
  if(rc) {
    if(have_seed)psa_destroy_key(s.seed);
    if(have_application)psa_destroy_key(s.application);
    if(have_custody)psa_destroy_key(s.custody);
    memset(custody_public,0,65);memset(application_public,0,65);
  }
  return rc;
}
int scope_custody_v1_bootstrap(const uint8_t scope[32],
                               uint8_t custody_public[65],
                               uint8_t application_public[65]) {
  uint8_t seed[32];int rc=-1;
  if(!scope||!custody_public||!application_public)return -1;
  memset(custody_public,0,65);memset(application_public,0,65);
  if(psa_generate_random(seed,32)==PSA_SUCCESS&&!zero(seed,32))
    rc=install(scope,seed,0,0,custody_public,application_public);
  wipe(seed,sizeof seed);return rc;
}
int scope_custody_v1_import(const uint8_t scope[32],const uint8_t seed[32],
                            const uint8_t expected_custody[65],
                            const uint8_t expected_application[65]) {
  uint8_t cp[65],ap[65];
  if(!scope||!seed||!expected_custody||!expected_application||zero(seed,32))return -1;
  return install(scope,seed,expected_custody,expected_application,cp,ap);
}
int scope_custody_v1_export(const uint8_t scope[32],
                            const uint8_t expected_custody[65],
                            const uint8_t expected_application[65],
                            uint8_t seed[32]) {
  uint8_t app[20],cs[32],as[32],cp[65],ap[65],got[65];
  size_t n=0;int rc=-1;
  if(!scope||!expected_custody||!expected_application||!seed)return -1;
  memset(seed,0,32);
  slots s=select_slots(scope);
  if(psa_export_key(s.seed,seed,32,&n)!=PSA_SUCCESS||n!=32||zero(seed,32)||
     app_address(app)||
     scope_seed_v1_derive(seed,app,scope,SCOPE_SEED_CUSTODY,cs,cp)||
     scope_seed_v1_derive(seed,app,scope,SCOPE_SEED_APPLICATION,as,ap)||
     memcmp(cp,expected_custody,65)||memcmp(ap,expected_application,65)||
     key_public(s.custody,got)||memcmp(got,cp,65)||
     key_public(s.application,got)||memcmp(got,ap,65))goto out;
  rc=0;
out:
  wipe(cs,sizeof cs);wipe(as,sizeof as);wipe(cp,sizeof cp);wipe(ap,sizeof ap);
  wipe(got,sizeof got);
  if(rc)wipe(seed,32);
  return rc;
}
int scope_custody_v1_seal(const uint8_t scope[32],
                          const uint8_t expected_custody[65],
                          const uint8_t expected_application[65],
                          psa_key_id_t sender_private,
                          const uint8_t sender_ephemeral_public[65],
                          const uint8_t recipient_ephemeral_public[65],
                          const uint8_t transcript_hash[32],
                          uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN]) {
  uint8_t seed[32];
  int rc=-1;
  if(!envelope)return -1;
  memset(envelope,0,SCOPE_SEED_ENVELOPE_LEN);
  if(scope_custody_v1_export(scope,expected_custody,expected_application,seed))
    return -1;
  rc=scope_seed_transfer_seal(sender_private,sender_ephemeral_public,seed,
                              recipient_ephemeral_public,transcript_hash,envelope);
  wipe(seed,sizeof seed);
  return rc;
}
int scope_custody_v1_open(const uint8_t scope[32],
                          const uint8_t expected_custody[65],
                          const uint8_t expected_application[65],
                          psa_key_id_t recipient_private,
                          const uint8_t sender_ephemeral_public[65],
                          const uint8_t transcript_hash[32],
                          const uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN]) {
  uint8_t seed[32];
  int rc=-1;
  if(!scope||!expected_custody||!expected_application||!envelope)return -1;
  if(scope_seed_transfer_open(recipient_private,sender_ephemeral_public,
                              transcript_hash,envelope,seed))return -1;
  rc=scope_custody_v1_import(scope,seed,expected_custody,expected_application);
  wipe(seed,sizeof seed);
  return rc;
}
int scope_custody_v1_possession(const uint8_t scope[32],
                                const uint8_t context[32],
                                const uint8_t expected_custody[65],
                                const uint8_t expected_application[65],
                                uint8_t custody_signature[64],
                                uint8_t application_signature[64]) {
  uint8_t seed[32],raw[96],app[20],digest[32];
  size_t cn=0,an=0;int rc=-1;
  if(!scope||!context||!custody_signature||!application_signature)return -1;
  memset(custody_signature,0,64);memset(application_signature,0,64);
  if(scope_custody_v1_export(scope,expected_custody,expected_application,seed)||
     app_address(app)||application_v1_possession_message(context,raw)||
     application_v1_graffiti_digest(app,scope,1,raw,sizeof raw,digest))goto out;
  slots s=select_slots(scope);
  if(psa_sign_hash(s.custody,PSA_ALG_ECDSA(PSA_ALG_SHA_256),context,32,
                   custody_signature,64,&cn)!=PSA_SUCCESS||cn!=64||
     psa_sign_hash(s.application,PSA_ALG_ECDSA(PSA_ALG_SHA_256),digest,32,
                   application_signature,64,&an)!=PSA_SUCCESS||an!=64)goto out;
  rc=0;
out:
  wipe(seed,sizeof seed);wipe(raw,sizeof raw);wipe(digest,sizeof digest);
  if(rc){memset(custody_signature,0,64);memset(application_signature,0,64);}
  return rc;
}
int scope_custody_v1_graffiti(const uint8_t category_scope[32],
                              const uint8_t expected_category_custody[65],
                              const uint8_t expected_category_application[65],
                              const uint8_t expected_overall_custody[65],
                              const uint8_t expected_overall_application[65],
                              const uint8_t *suffix,size_t suffix_len,
                              uint8_t category_signature[64],
                              uint8_t overall_signature[64]) {
  uint8_t seed[32],overall[32]={0};
  if(!category_scope||zero(category_scope,32)||!category_signature||
     !overall_signature)return -1;
  memset(category_signature,0,64);memset(overall_signature,0,64);
  if(scope_custody_v1_export(category_scope,expected_category_custody,
                              expected_category_application,seed))return -1;
  wipe(seed,sizeof seed);
  if(scope_custody_v1_export(overall,expected_overall_custody,
                              expected_overall_application,seed))return -1;
  wipe(seed,sizeof seed);
  return application_sign_graffiti(CATEGORY_APPLICATION,OVERALL_APPLICATION,
                                    category_scope,suffix,suffix_len,
                                    category_signature,overall_signature);
}
int scope_custody_v1_public(const uint8_t scope[32],uint8_t custody[65],
                            uint8_t application[65]) {
  if(!scope||!custody||!application)return -1;
  slots s=select_slots(scope);
  return absent(s.seed)||key_public(s.custody,custody)||
         key_public(s.application,application)?-1:0;
}
int scope_custody_v1_discard(const uint8_t scope[32]) {
  if(!scope)return -1;
  slots s=select_slots(scope);
  psa_key_id_t ids[3]={s.seed,s.custody,s.application};
  for(int i=0;i<3;i++)
    if(!absent(ids[i])&&psa_destroy_key(ids[i])!=PSA_SUCCESS)return -1;
  return 0;
}
int scope_custody_v1_selftest(void) {
  uint8_t category[32]={1},overall[32]={0};
  uint8_t cc[65],ca[65],oc[65],oa[65],seed[32];
  slots c=select_slots(category),o=select_slots(overall);
  unsigned occupied=(!absent(c.seed))|((!absent(c.custody))<<1)|
                    ((!absent(c.application))<<2)|((!absent(o.seed))<<3)|
                    ((!absent(o.custody))<<4)|((!absent(o.application))<<5);
  if(occupied!=63)return 20+(int)occupied;
  {
    psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t st=psa_get_key_attributes(c.custody,&a);
    psa_reset_key_attributes(&a);
    if(st==PSA_ERROR_DOES_NOT_EXIST)return 77;
    if(st!=PSA_SUCCESS)return (int)-st;
    size_t n=0;
    st=psa_export_public_key(c.custody,cc,65,&n);
    if(st==PSA_ERROR_NOT_SUPPORTED)return 79;
    if(st==PSA_ERROR_NOT_PERMITTED)return 80;
    if(st==PSA_ERROR_DOES_NOT_EXIST)return 81;
    if(st!=PSA_SUCCESS)return 82;
    if(n!=65||cc[0]!=4)return 83;
  }
  if(key_public(c.application,ca))return 74;
  if(key_public(o.custody,oc))return 75;
  if(key_public(o.application,oa))return 76;
  if(scope_custody_v1_export(category,cc,ca,seed))return 72;
  wipe(seed,sizeof seed);
  if(scope_custody_v1_export(overall,oc,oa,seed))return 73;
  wipe(seed,sizeof seed);
  return 70;
}
