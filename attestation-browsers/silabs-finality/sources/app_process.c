/* SPDX-License-Identifier: MIT
 * Bounded serial transport for a native Ethereum verification prototype.
 * All supplied bytes are untrusted. No RPC/TLS authenticity is assumed here.
 */
#include "app_process.h"
#include "bls_verify.h"
#include "sl_iostream.h"
#include "sl_sleeptimer.h"
#include "em_device.h"
#include "consensus.h"
#include "network.h"
#include "psa/crypto.h"
#include "sl_se_manager.h"
#include "app_se_manager_attestation.h"
#include "mbedtls/sha256.h"
#include <stdio.h>
#include <string.h>
#include <inttypes.h>
extern sl_iostream_t *sl_iostream_vcom_handle;
extern uint32_t __StackLimit, __StackTop;
static uint8_t packet[28000],frame[1030];
static size_t used;
static bls_committee committee;
static lc_store store;
static int initialized;
static uint64_t ms(void) {
  uint64_t value=0;sl_sleeptimer_tick64_to_ms(sl_sleeptimer_get_tick_count64(),&value);return value;
}
static void emit(uint8_t type,const void *p,size_t n) {
  uint8_t h[3]={type,(uint8_t)(n>>8),(uint8_t)n};
  sl_iostream_write(sl_iostream_vcom_handle,h,3);
  if(n)sl_iostream_write(sl_iostream_vcom_handle,p,n);
}
static int exact(void *p,size_t n) {
  uint8_t *b=p;size_t got=0;uint64_t deadline=ms()+30000;
  while(got<n) {
    size_t r=0;sl_iostream_read(sl_iostream_vcom_handle,b+got,n-got,&r);got+=r;
    if(ms()>deadline)return 0;
  }return 1;
}
static void paint(void) {
  uint32_t irq=__get_PRIMASK();__disable_irq();
  uintptr_t top=__get_MSP()-512;
  for(volatile uint32_t *p=&__StackLimit;(uintptr_t)p<top;p++)*p=0xa5a5a5a5;
  __set_PRIMASK(irq);
}
static unsigned stack_used(void) {
  uint32_t *p=&__StackLimit;while(p<&__StackTop && *p==0xa5a5a5a5)p++;
  return (unsigned)((uintptr_t)&__StackTop-(uintptr_t)p);
}
static void be64(uint8_t *p,uint64_t n) {for(unsigned i=0;i<8;i++)p[7-i]=(uint8_t)(n>>(8*i));}
void app_process_action(void) {
  if(!initialized){
    if(sl_sleeptimer_init()!=SL_STATUS_OK || sl_se_init()!=SL_STATUS_OK || psa_crypto_init()!=PSA_SUCCESS)return;
    initialized=1;emit(11,0,0);
  }
  uint8_t hdr[3];
  if(!exact(hdr,3))return;
  size_t n=((size_t)hdr[1]<<8)|hdr[2];
  if(n>sizeof frame){emit(10,"oversize; reset required",24);while(1){} }
  if(!exact(frame,n)){used=0;emit(10,"timeout",7);return;}
  if(hdr[0]==40) {
    if(n<4){emit(10,"chunk",5);return;}
    size_t off=((size_t)frame[0]<<24)|((size_t)frame[1]<<16)|((size_t)frame[2]<<8)|frame[3];
    if(off==0)used=0;
    if(off!=used || n-4>sizeof packet-used){emit(10,"offset",6);return;}
    memcpy(packet+used,frame+4,n-4);used+=n-4;emit(41,0,0);return;
  }
  if(hdr[0]==42 && n==0 && used==24768) {
    char result[300];paint();uint64_t t=ms();
    int loaded=bls_load(&committee,packet);uint64_t t1=ms();
    int ok=loaded && bls_check(&committee,packet+24576,packet+24640,packet+24736);
    uint64_t t2=ms();unsigned stack=stack_used();
    int len=snprintf(result,sizeof result,"{\"loaded\":%d,\"valid\":%d,\"load_ms\":%lu,\"verify_ms\":%lu,\"stack_bytes\":%u,\"stack_guard\":%d,\"committee_bytes\":%u}",loaded,ok,(unsigned long)(t1-t),(unsigned long)(t2-t1),stack,__StackLimit==0xa5a5a5a5,(unsigned)sizeof committee);
    emit(43,result,(size_t)len);used=0;return;
  }
  if((hdr[0]==44 || hdr[0]==45) && n==0) {
    char result[500],root[65],state[65];paint();uint64_t t=ms();
    uint64_t now=LC_BUILD_SLOT+ms()/12000;
    int code=hdr[0]==44 ? lc_bootstrap(&store,&network,packet,used,now) : lc_update(&store,&network,packet,used,now);
    uint64_t elapsed=ms()-t;unsigned stack=stack_used();
    static const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<32;i++) {
      root[2*i]=hex[store.finalized_root[i]>>4];root[2*i+1]=hex[store.finalized_root[i]&15];
      state[2*i]=hex[store.execution_state_root[i]>>4];state[2*i+1]=hex[store.execution_state_root[i]&15];
    }root[64]=state[64]=0;
    int len=snprintf(result,sizeof result,"{\"code\":%d,\"reason\":\"%s\",\"ms\":%lu,\"slot\":%lu,\"block\":%lu,\"next_known\":%d,\"root\":\"%s\",\"state_root\":\"%s\",\"stack_bytes\":%u,\"stack_guard\":%d}",code,lc_error(code),(unsigned long)elapsed,(unsigned long)store.finalized_slot,(unsigned long)store.execution_block,store.next_known,root,state,stack,__StackLimit==0xa5a5a5a5);
    emit(46,result,(size_t)len);used=0;return;
  }
  if(hdr[0]==47 && n==32 && store.execution_known) {
    /* Domain16, chain8, checkpoint32, finalized slot8, beacon root32,
     * execution block8, execution state root32, verifier challenge32. */
    uint8_t receipt[168]={0},nonce[32],token[1024];size_t tn=0;
    memcpy(receipt,"chip-final-v1",13);be64(receipt+16,11155111);
    memcpy(receipt+24,network.checkpoint,32);be64(receipt+56,store.finalized_slot);
    memcpy(receipt+64,store.finalized_root,32);be64(receipt+96,store.execution_block);
    memcpy(receipt+104,store.execution_state_root,32);memcpy(receipt+136,frame,32);
    if(mbedtls_sha256(receipt,sizeof receipt,nonce,0) ||
       get_attested_token_with_nonce(nonce,32,token,sizeof token,&tn)!=SL_STATUS_OK) {
      emit(10,"attestation failed",18);return;
    }
    emit(48,receipt,sizeof receipt);emit(7,token,tn);return;
  }
  emit(10,"command/length",14);
}
