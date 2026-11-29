/* SPDX-License-Identifier: MIT
 * Finalized-only Sepolia Fulu subset of Ethereum sync protocol. No force update,
 * optimistic state, checkpoint fallback, malloc, or host-supplied signing root.
 * Wire encoding is specified by host/pack.py. Parsing precedes pointer access.
 */
#include "consensus.h"
#include <string.h>
#ifdef LC_HOST
#include <openssl/sha.h>
static int sha(const void *p,size_t n,uint8_t out[32]) {return SHA256(p,n,out)!=0;}
#else
#include "mbedtls/sha256.h"
static int sha(const void *p,size_t n,uint8_t out[32]) {return mbedtls_sha256(p,n,out,0)==0;}
#endif
#define FULU_SLOT (272640ULL*32)
#define PERIOD 8192ULL
#define BOOT_SIZE (112+24624+192)
#define UPDATE_BASE (112+112+224+8+64+96+1)
#define NEXT_SIZE (24624+192)
#define EXEC_SIZE (32+128+32+160+8+160)
/* Single-threaded scratch: not part of committed state. */
static bls_committee candidate;
static uint64_t le64(const uint8_t *p) {uint64_t n=0;for(unsigned i=0;i<8;i++)n|=(uint64_t)p[i]<<(8*i);return n;}
static int pair(const uint8_t a[32],const uint8_t b[32],uint8_t out[32]) {
  uint8_t both[64];memcpy(both,a,32);memcpy(both+32,b,32);return sha(both,64,out);
}
static int branch(const uint8_t leaf[32],const uint8_t *proof,unsigned index,const uint8_t root[32]) {
  uint8_t value[32];memcpy(value,leaf,32);
  while(index>1) {
    if(!(index&1) ? !pair(value,proof,value) : !pair(proof,value,value))return 0;
    proof+=32;index>>=1;
  }
  return memcmp(value,root,32)==0;
}
static int beacon_root(const uint8_t *b,uint8_t root[32]) {
  uint8_t nodes[8][32]={{0}};memcpy(nodes[0],b,8);memcpy(nodes[1],b+8,8);
  memcpy(nodes[2],b+16,96);
  for(unsigned width=8;width>1;width/=2)
    for(unsigned i=0;i<width;i+=2)if(!pair(nodes[i],nodes[i+1],nodes[i/2]))return 0;
  memcpy(root,nodes[0],32);return 1;
}
static int committee_root(const uint8_t *c,uint8_t root[32]) {
  /* Streaming binary Merkle accumulator: only 10 hashes, rather than 512. */
  uint8_t stack[10][32],v[32],padded[64]={0},aggregate[32];
  for(unsigned i=0;i<512;i++) {
    memcpy(padded,c+48*i,48);if(!sha(padded,64,v))return 0;
    unsigned level=0,n=i;
    while(n&1){if(!pair(stack[level],v,v))return 0;n>>=1;level++;}
    memcpy(stack[level],v,32);
  }
  memcpy(padded,c+24576,48);if(!sha(padded,64,aggregate))return 0;
  return pair(stack[9],aggregate,root);
}
int lc_bootstrap(lc_store *s,const lc_config *cfg,const uint8_t *p,size_t n,uint64_t now) {
  uint8_t root[32],croot[32];
  if(s->initialized)return 1;
  if(n!=BOOT_SIZE)return 2;
  uint64_t slot=le64(p);
  if(slot<FULU_SLOT || slot>now || now-slot>100800)return 3;
  if(!beacon_root(p,root)||memcmp(root,cfg->checkpoint,32))return 4;
  if(!committee_root(p+112,croot)||!branch(croot,p+112+24624,86,p+48))return 5;
  if(!bls_load(&candidate,p+112))return 6;
  /* Commit only after all validation succeeds. */
  memset(s,0,sizeof *s);memcpy(&s->current,&candidate,sizeof candidate);
  memcpy(s->finalized_root,root,32);s->finalized_slot=slot;s->initialized=1;return 0;
}
int lc_update(lc_store *s,const lc_config *cfg,const uint8_t *p,size_t n,uint64_t now) {
  uint8_t ar[32],fr[32],nr[32],signing[32],forkdata[64]={0},domain[32]={7},forkroot[32];
  if(!s->initialized)return 7;
  if(n<UPDATE_BASE || p[616]>1)return 2;
  int has_next=p[616];
  if(n!=UPDATE_BASE+(has_next?NEXT_SIZE:0)+EXEC_SIZE)return 2;
  const uint8_t *a=p,*f=p+112,*finbranch=p+224,*bits=p+456,*sig=p+520;
  const uint8_t *nc=p+617,*ex=nc+(has_next?NEXT_SIZE:0);
  uint64_t as=le64(a),fs=le64(f),ss=le64(p+448),period=s->finalized_slot/PERIOD;
  uint64_t ap=as/PERIOD,fp=fs/PERIOD,sp=ss/PERIOD;
  if(as<FULU_SLOT || fs<FULU_SLOT || ss<=as || as<fs || ss>now)return 3;
  if(sp!=period && !(s->next_known && sp==period+1))return 8;
  if(fp<period || fp>period+1 || fs<s->finalized_slot)return 9;
  if(as<=s->finalized_slot && !(has_next && !s->next_known && ap==period))return 9;
  unsigned votes=0;for(unsigned i=0;i<64;i++)for(unsigned j=0;j<8;j++)votes+=(bits[i]>>j)&1;
  if(votes<342)return 10;
  if(!beacon_root(a,ar)||!beacon_root(f,fr)||!branch(fr,finbranch,169,a+48))return 11;
  if(fs==s->finalized_slot && memcmp(fr,s->finalized_root,32))return 11;
  if(has_next) {
    if(!committee_root(nc,nr)||!branch(nr,nc+24624,87,a+48))return 12;
    if(ap==period && s->next_known && memcmp(nr,s->next_root,32))return 12;
  }
  /* Authenticate selected execution payload fields against finalized body root.
   * Post-Deneb payload has 17 fields merkleized to 32 leaves. */
  if(!branch(ex,ex+32,25,f+80) || !branch(ex+160,ex+192,34,ex))return 13;
  uint8_t blockleaf[32]={0};memcpy(blockleaf,ex+352,8);
  if(!branch(blockleaf,ex+360,38,ex))return 13;
  /* Signature slot-1 determines domain. This build supports Fulu only. */
  if(ss-1<FULU_SLOT)return 3;
  forkdata[0]=0x90;forkdata[3]=0x75;memcpy(forkdata+32,cfg->genesis,32);
  if(!sha(forkdata,64,forkroot))return 14;
  memcpy(domain+4,forkroot,28);if(!pair(ar,domain,signing))return 14;
  if(!bls_check(sp==period?&s->current:&s->next,bits,sig,signing))return 15;
  int install=has_next && ap==fp && (!s->next_known || fp==period+1);
  if(fp==period+1 && !s->next_known)return 8;
  if(install && !bls_load(&candidate,nc))return 6;
  if(fs==s->finalized_slot && !install)return 9;
  uint64_t block=le64(ex+352);
  if(s->execution_known && (block<s->execution_block ||
      (fs>s->finalized_slot && block<=s->execution_block)))return 16;
  /* Atomic logical commit: no validation or allocation follows this point. */
  if(fp==period+1) {memcpy(&s->current,&s->next,sizeof s->current);s->next_known=0;}
  if(install){memcpy(&s->next,&candidate,sizeof candidate);memcpy(s->next_root,nr,32);s->next_known=1;}
  s->finalized_slot=fs;memcpy(s->finalized_root,fr,32);
  memcpy(s->execution_state_root,ex+160,32);s->execution_block=block;s->execution_known=1;
  return 0;
}
const char *lc_error(int e) {
  static const char *names[]={"ok","already initialized","length","slot/fork/time","checkpoint","committee proof","committee key","not initialized","period","stale/replay","quorum","finality proof","next committee","execution proof","hash","BLS signature","execution rollback"};
  return (e>=0 && (unsigned)e<sizeof names/sizeof names[0])?names[e]:"unknown";
}
