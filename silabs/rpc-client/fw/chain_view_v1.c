#include "chain_view_v1.h"
#include "policy.h"
#include "policy_reader.h"
#include "protocol.h"
#include <string.h>

static int zero(const uint8_t *p, size_t n) {
  uint8_t any = 0;
  for (size_t i = 0; i < n; i++) any |= p[i];
  return any == 0;
}
static int u64(const uint8_t *w, uint64_t *v) {
  if (!zero(w, 24)) return -1;
  *v = 0;
  for (size_t i = 24; i < 32; i++) *v = (*v << 8) | w[i];
  return 0;
}
static int flag(const uint8_t *w, uint8_t *v) {
  if (!zero(w, 31) || w[31] > 1) return -1;
  *v = w[31];
  return 0;
}
static int address(const uint8_t *w, uint8_t out[20]) {
  if (!zero(w, 12)) return -1;
  memcpy(out, w + 12, 20);
  return 0;
}
static void point(const uint8_t *w, uint8_t out[65]) {
  out[0] = 4;
  memcpy(out + 1, w, 64);
}
static int member(const uint8_t *w, chain_member *m) {
  memcpy(m->category, w + 32, 32);
  memcpy(m->key_hash, w + 160, 32);
  memcpy(m->adapter_code, w + 224, 32);
  memcpy(m->family, w + 256, 32);
  memcpy(m->policy, w + 288, 32);
  return address(w, m->owner) || u64(w + 64, &m->last_checked) ||
         flag(w + 96, &m->revoked) || flag(w + 128, &m->active) ||
         address(w + 192, m->adapter) || flag(w + 320, &m->overall) ||
         flag(w + 352, &m->enabled) ? -1 : 0;
}
static int keys(const uint8_t *w, chain_keys *k) {
  point(w, k->custody);
  memcpy(k->custody_member, w + 64, 32);
  point(w + 128, k->application);
  memcpy(k->application_member, w + 192, 32);
  return flag(w + 96, &k->custody_committed) || u64(w + 224, &k->epoch) ||
         flag(w + 256, &k->application_committed) ? -1 : 0;
}

size_t chain_view_call_len(void) { return sizeof policy_reader_code + 128; }

int chain_view_call(const uint8_t local[32], const uint8_t peer[32],
                    const uint8_t scope[32], uint8_t *out, size_t cap) {
  if (!local || !peer || !scope || !out || cap < chain_view_call_len()) return -1;
  uint8_t *args = out + sizeof policy_reader_code;
  memcpy(out, policy_reader_code, sizeof policy_reader_code);
  memset(args, 0, 32);
  if (rpc_unhex(RPC_APPLICATION, 40, args + 12, 20) != 20) return -1;
  memcpy(args + 32, local, 32);
  memcpy(args + 64, peer, 32);
  memcpy(args + 96, scope, 32);
  return 0;
}

int chain_view_decode(const uint8_t *w, size_t n, chain_view *v) {
  uint64_t chain;
  if (!w || !v || n != CHAIN_VIEW_LEN) return -1;
  memset(v, 0, sizeof *v);
  memcpy(v->codehash, w + 96, 32);
  return u64(w, &chain) || chain != RPC_CHAIN_ID ||
         u64(w + 32, &v->number) || u64(w + 64, &v->timestamp) ||
         flag(w + 128, &v->paused) || member(w + 160, &v->local) ||
         member(w + 544, &v->peer) || keys(w + 928, &v->scope) ||
         keys(w + 1216, &v->overall) ? -1 : 0;
}
