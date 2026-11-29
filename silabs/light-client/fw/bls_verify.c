/* SPDX-License-Identifier: MIT */
#include "bls_verify.h"
#include <string.h>
static const uint8_t dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
int bls_load(bls_committee *out, const uint8_t *compressed) {
  for (unsigned i=0;i<COMMITTEE_SIZE;i++) {
    blst_p1_affine *p=&out->keys[i];
    if (blst_p1_uncompress(p,compressed+48*i)!=BLST_SUCCESS ||
        blst_p1_affine_is_inf(p) || !blst_p1_affine_in_g1(p)) return 0;
  }
  return 1;
}
int bls_check(const bls_committee *committee, const uint8_t bits[64],
              const uint8_t signature[96], const uint8_t message[32]) {
  unsigned count=0;
  blst_p1 aggregate;
  blst_p1_affine key;
  blst_p2_affine sig;
  memset(&aggregate,0,sizeof aggregate);
  for(unsigned i=0;i<COMMITTEE_SIZE;i++) if(bits[i/8] & (1u << (i%8))) {
    blst_p1_add_or_double_affine(&aggregate,&aggregate,&committee->keys[i]);
    count++;
  }
  if(count*3 < COMMITTEE_SIZE*2 || blst_p1_is_inf(&aggregate)) return 0;
  blst_p1_to_affine(&key,&aggregate);
  if(blst_p2_uncompress(&sig,signature)!=BLST_SUCCESS ||
     blst_p2_affine_is_inf(&sig)) return 0;
  /* CoreVerify performs subgroup checks for both aggregate key and signature. */
  return blst_core_verify_pk_in_g1(&key,&sig,1,message,32,dst,sizeof(dst)-1,0,0)
         == BLST_SUCCESS;
}
