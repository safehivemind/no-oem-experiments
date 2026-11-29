/* Deterministic malformed-input stress harness; run with ASan + UBSan. */
#include "protocol.h"
#include <stdint.h>
#include <string.h>
static uint32_t state=0x38c291ab;
static uint32_t rnd(void){state^=state<<13;state^=state>>17;state^=state<<5;return state;}
int main(void){
  char input[4096],copy[4096],result[4098];
  for(unsigned trial=0;trial<50000;trial++){
    size_t n=rnd()%sizeof input;
    for(size_t i=0;i<n;i++)input[i]=(char)rnd();
    char *body;size_t len;rpc_member m;uint64_t v;
    memcpy(copy,input,n);rpc_http(copy,n,&body,&len);
    rpc_result(input,n,7,result,sizeof result);
    input[n]=0; /* n is strictly less than sizeof input */
    rpc_decode_member(input,&m);rpc_quantity(input,&v);rpc_bool(input);
  }
  return 0;
}
