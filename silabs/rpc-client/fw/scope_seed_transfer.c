#include "scope_seed_transfer.h"
#include "scope_session.h"
#include <string.h>

static int zero(const uint8_t *p,size_t n) {
  uint8_t any=0;
  for(size_t i=0;i<n;i++) any|=p[i];
  return any==0;
}
static void wipe(void *p,size_t n) {
  volatile uint8_t *v=p;
  while(n--) *v++=0;
}
int scope_seed_transfer_seal(psa_key_id_t sender_private,
                             const uint8_t sender_ephemeral_public[65],
                             const uint8_t seed[32],
                             const uint8_t recipient_public[65],
                             const uint8_t transcript_hash[32],
                             uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN]) {
  psa_key_id_t aes=0;
  uint8_t actual_public[65];
  size_t public_len=0;
  size_t used=0;
  int rc=-1;
  if(!sender_private||!seed||!recipient_public||!transcript_hash||!sender_ephemeral_public||
     !envelope||zero(seed,32)||zero(transcript_hash,32)) return -1;
  memset(envelope,0,SCOPE_SEED_ENVELOPE_LEN);
  if(psa_export_public_key(sender_private,actual_public,65,&public_len)!=PSA_SUCCESS||
     public_len!=65||memcmp(actual_public,sender_ephemeral_public,65)||
     scope_session_receiver(sender_private,recipient_public,transcript_hash,&aes))
    return -1;
  if(psa_generate_random(envelope,12)!=PSA_SUCCESS) goto out;
  if(psa_aead_encrypt(aes,PSA_ALG_GCM,envelope,12,transcript_hash,32,
                      seed,32,envelope+12,48,&used)!=PSA_SUCCESS||used!=48)
    goto out;
  rc=0;
out:
  psa_destroy_key(aes);
  if(rc) memset(envelope,0,SCOPE_SEED_ENVELOPE_LEN);
  return rc;
}
int scope_seed_transfer_open(psa_key_id_t recipient_private,
                             const uint8_t sender_ephemeral_public[65],
                             const uint8_t transcript_hash[32],
                             const uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN],
                             uint8_t seed[32]) {
  psa_key_id_t aes=0;
  size_t used=0;
  int rc=-1;
  if(!recipient_private||!sender_ephemeral_public||!transcript_hash||
     !envelope||!seed||zero(transcript_hash,32)) return -1;
  memset(seed,0,32);
  if(scope_session_receiver(recipient_private,sender_ephemeral_public,
                             transcript_hash,&aes)) return -1;
  if(psa_aead_decrypt(aes,PSA_ALG_GCM,envelope,12,transcript_hash,32,
                      envelope+12,48,seed,32,&used)==PSA_SUCCESS&&used==32&&
      !zero(seed,32)) rc=0;
  psa_destroy_key(aes);
  if(rc) wipe(seed,32);
  return rc;
}
