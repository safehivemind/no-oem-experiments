/* SPDX-License-Identifier: MIT
 * Native ASan/UBSan bounds/state stress for exact-length untrusted messages. */
#include "consensus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
static uint32_t rng=0x73ba8219;
static uint32_t random32(void){rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return rng;}
static lc_store store,before;
static uint8_t data[28000];
int main(void) {
  lc_config config={{0},{0}};
  for(unsigned i=0;i<50000;i++) {
    size_t n=random32()%sizeof data;
    for(size_t j=0;j<n;j++)data[j]=(uint8_t)random32();
    if(i%4==0)n=24928;
    if(i%4==1)n=1137;
    if(i%4==2)n=25953;
    memset(&store,0,sizeof store);store.initialized=(i&1);
    store.finalized_slot=11187199;before=store;
    int result=store.initialized?lc_update(&store,&config,data,n,11198000):lc_bootstrap(&store,&config,data,n,11198000);
    assert(result!=0);assert(memcmp(&store,&before,sizeof store)==0);
  }
  puts("50000 malformed messages rejected without state mutation");
}
