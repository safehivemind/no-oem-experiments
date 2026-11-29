#include "graffiti.h"
#include <assert.h>
#include <string.h>

static void reject(const uint8_t *s, size_t n) {
  uint8_t out[600] = {0}; size_t len = 999;
  assert(graffiti_message(s,n,out,sizeof out,&len) == -1);
  assert(len == 999 && out[0] == 0);
}
int main(void) {
  uint8_t out[600]; size_t n = 0;
  assert(graffiti_message(NULL,0,out,sizeof out,&n) == 0);
  assert(n == 17 && memcmp(out,"No-OEM Graffiti: ",n) == 0);
  const uint8_t text[] = {'h','i',' ',0xf0,0x9f,0x8c,0x8d};
  assert(graffiti_message(text,sizeof text,out,sizeof out,&n) == 0);
  assert(n == 17 + sizeof text && memcmp(out+17,text,sizeof text) == 0);
  assert(graffiti_message(text,sizeof text,out,17 + sizeof text - 1,&n) == -1);
  const uint8_t overlong[] = {0xc0,0x80}; reject(overlong,sizeof overlong);
  const uint8_t surrogate[] = {0xed,0xa0,0x80}; reject(surrogate,sizeof surrogate);
  const uint8_t too_high[] = {0xf4,0x90,0x80,0x80}; reject(too_high,sizeof too_high);
  const uint8_t incomplete[] = {0xe2,0x82}; reject(incomplete,sizeof incomplete);
  const uint8_t stray[] = {0x80}; reject(stray,sizeof stray);
  return 0;
}
