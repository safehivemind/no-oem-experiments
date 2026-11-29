#include "peer_exchange_v1.h"
#include "admission_v1.h"
#include "application_v1.h"
#include "chain_view_v1.h"
#include "mbedtls/bignum.h"
#include "peer_v1.h"
#include "policy.h"
#include "protocol.h"
#include "psa/crypto.h"
#include "scope_custody_v1.h"
#include "scope_session.h"
#include "sl_psa_values.h"
#include <string.h>

/* Canonical transcript offsets (docs/PROTOCOL.md). */
enum { T_RUN = 77, T_MEMBER = 109, T_CATEGORY = 173, T_CHALLENGE = 237,
       T_EPHEMERAL = 301, T_BLOCK_HASH = 431, T_BLOCK = 463, T_SCOPE = 471,
       T_EXPIRY = 511, T_ACTION = 519 };
/* Request word offsets (DemoV1.Request ABI). */
enum { R_CATEGORY = 32, R_VALID_UNTIL = 192, R_SCOPE = 224, R_KEY_X = 288, R_ENVELOPE = 352,
       R_APP_KEY_X = 384 };

typedef struct {
  uint8_t used, proposed, accepted;
  uint8_t id[32], challenge[32], ephemeral[65], member[32];
  uint8_t hash[32], peer_key[65], signature[64], acceptance[64];
  uint8_t transcript[PEER_V1_TRANSCRIPT_LEN];
  size_t peer_len;
  psa_key_id_t ecdh;
  uint64_t start;
} session;

static struct {
  uint8_t app[20], runtime[32], run[32], category[32], family[32], policy[32],
      pixel[32], dstack[32];
} pin;
static psa_key_id_t identity;
static uint8_t identity_public[65], identity_hash[32];
static session sessions[PX_SESSIONS];
/* Exact public results of released/imported parcels, so a lost response is
 * answered without a second release or import. Two per direction suffice for
 * a three-member run; the oldest is overwritten. */
typedef struct {
  uint8_t used, hash[32], envelope[SCOPE_SEED_ENVELOPE_LEN], digest[32];
  uint8_t acceptance[72], parcel[72];
  size_t acceptance_len, parcel_len;
} parcel;
static parcel sent[2], received[2];
static unsigned sent_next, received_next;
/* SHA-256 of the envelope actually imported per scope (overall, category). */
static uint8_t imported[2][32];
static uint8_t call[2400], raw_view[CHAIN_VIEW_LEN];
static chain_view latest, finalized, selected;

static const uint8_t acceptance_domain[] = "No-OEM peer acceptance v1";
static const uint8_t parcel_domain[] = "No-OEM donor parcel receipt v1";
static const char p256_order[] =
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";

static int zero(const uint8_t *p, size_t n) {
  uint8_t any = 0;
  for (size_t i = 0; i < n; i++) any |= p[i];
  return any == 0;
}
static uint64_t be64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
  return v;
}
static int sha256(const uint8_t *p, size_t n, uint8_t out[32]) {
  size_t used = 0;
  return psa_hash_compute(PSA_ALG_SHA_256, p, n, out, 32, &used) == PSA_SUCCESS &&
         used == 32 ? 0 : -1;
}
static int load_pins(void) {
  return rpc_unhex(RPC_APPLICATION, 40, pin.app, 20) != 20 ||
         rpc_unhex(RPC_APPLICATION_RUNTIME, 64, pin.runtime, 32) != 32 ||
         rpc_unhex(RPC_RUN_ID, 64, pin.run, 32) != 32 ||
         rpc_unhex(RPC_SILABS_CATEGORY, 64, pin.category, 32) != 32 ||
         rpc_unhex(RPC_SILABS_FAMILY, 64, pin.family, 32) != 32 ||
         rpc_unhex(RPC_SILABS_POLICY, 64, pin.policy, 32) != 32 ||
         rpc_unhex(RPC_PIXEL_FAMILY, 64, pin.pixel, 32) != 32 ||
         rpc_unhex(RPC_DSTACK_FAMILY, 64, pin.dstack, 32) != 32 ? -1 : 0;
}

/* ---- signatures ---- */
static int low_s(uint8_t sig[64]) {
  mbedtls_mpi n, s;
  mbedtls_mpi_init(&n);
  mbedtls_mpi_init(&s);
  int rc = mbedtls_mpi_read_string(&n, 16, p256_order) ||
           mbedtls_mpi_read_binary(&s, sig + 32, 32) ||
           mbedtls_mpi_shift_l(&s, 1) ? -1 : 0;
  if (!rc && mbedtls_mpi_cmp_mpi(&s, &n) > 0)
    rc = mbedtls_mpi_read_binary(&s, sig + 32, 32) ||
         mbedtls_mpi_sub_mpi(&s, &n, &s) ||
         mbedtls_mpi_write_binary(&s, sig + 32, 32) ? -1 : 0;
  mbedtls_mpi_free(&n);
  mbedtls_mpi_free(&s);
  return rc;
}
static int high_s(const uint8_t sig[64]) {
  uint8_t copy[64];
  memcpy(copy, sig, 64);
  return low_s(copy) || memcmp(copy, sig, 64);
}
/* Domain30 || SHA256(transcript) || SHA256(envelope) || SHA256(acceptance). */
static int parcel_preimage(const uint8_t hash[32], const uint8_t digest[32],
                           const uint8_t *acceptance, size_t n, uint8_t out[126]) {
  memcpy(out, parcel_domain, 30);
  memcpy(out + 30, hash, 32);
  memcpy(out + 62, digest, 32);
  return sha256(acceptance, n, out + 94);
}
static int sign(const uint8_t *message, size_t n, uint8_t sig[64]) {
  uint8_t digest[32];
  size_t used = 0;
  if (!identity || sha256(message, n, digest) ||
      psa_sign_hash(identity, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32, sig,
                    64, &used) != PSA_SUCCESS || used != 64)
    return -1;
  return low_s(sig);
}
/* Strict DER ECDSA-Sig-Value to r32||s32. */
static int der_raw(const uint8_t *d, size_t n, uint8_t out[64]) {
  size_t p = 2;
  if (n < 8 || n > 72 || d[0] != 0x30 || d[1] != n - 2) return -1;
  for (int i = 0; i < 2; i++) {
    if (p + 2 > n || d[p] != 2) return -1;
    size_t len = d[p + 1];
    const uint8_t *v = d + p + 2;
    if (!len || len > 33 || p + 2 + len > n || (v[0] & 0x80) ||
        (len > 1 && !v[0] && !(v[1] & 0x80)) || (len == 33 && v[0]))
      return -1;
    p += 2 + len;
    if (len == 33) v++, len--;
    memset(out + 32 * i, 0, 32 - len);
    memcpy(out + 32 * i + 32 - len, v, len);
  }
  return p == n ? 0 : -1;
}
static int verify(const uint8_t pub[65], int k1, const uint8_t *message,
                  size_t n, const uint8_t *sig, size_t sig_len) {
  uint8_t digest[32], raw[64];
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t key = 0;
  if (k1 ? der_raw(sig, sig_len, raw) : sig_len != 64) return -1;
  if (!k1) memcpy(raw, sig, 64);
  if (sha256(message, n, digest)) return -1;
  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(k1 ? PSA_ECC_FAMILY_SECP_K1
                                                      : PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a, 256);
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
  psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st = psa_import_key(&a, pub, 65, &key);
  psa_reset_key_attributes(&a);
  if (st != PSA_SUCCESS) return -1;
  st = psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, 32, raw, 64);
  psa_destroy_key(key);
  return st == PSA_SUCCESS ? 0 : -1;
}
/* dstack peer keys are compressed secp256k1; PSA imports uncompressed only. */
static int expand_k1(const uint8_t in[33], uint8_t out[65]) {
  mbedtls_mpi p, x, y, t, e, check;
  mbedtls_mpi_init(&p); mbedtls_mpi_init(&x); mbedtls_mpi_init(&y);
  mbedtls_mpi_init(&t); mbedtls_mpi_init(&e); mbedtls_mpi_init(&check);
  int rc = -1;
  if ((in[0] != 2 && in[0] != 3) ||
      mbedtls_mpi_read_string(&p, 16,
          "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F") ||
      mbedtls_mpi_read_binary(&x, in + 1, 32) ||
      mbedtls_mpi_cmp_mpi(&x, &p) >= 0 || mbedtls_mpi_mul_mpi(&t, &x, &x) ||
      mbedtls_mpi_mod_mpi(&t, &t, &p) || mbedtls_mpi_mul_mpi(&t, &t, &x) ||
      mbedtls_mpi_add_int(&t, &t, 7) || mbedtls_mpi_mod_mpi(&t, &t, &p) ||
      mbedtls_mpi_add_int(&e, &p, 1) || mbedtls_mpi_shift_r(&e, 2) ||
      mbedtls_mpi_exp_mod(&y, &t, &e, &p, NULL) ||
      mbedtls_mpi_mul_mpi(&check, &y, &y) ||
      mbedtls_mpi_mod_mpi(&check, &check, &p) ||
      mbedtls_mpi_cmp_mpi(&check, &t))
    goto done;
  if (mbedtls_mpi_get_bit(&y, 0) != (in[0] & 1) && mbedtls_mpi_sub_mpi(&y, &p, &y))
    goto done;
  out[0] = 4;
  memcpy(out + 1, in + 1, 32);
  rc = mbedtls_mpi_write_binary(&y, out + 33, 32) ? -1 : 0;
done:
  mbedtls_mpi_free(&p); mbedtls_mpi_free(&x); mbedtls_mpi_free(&y);
  mbedtls_mpi_free(&t); mbedtls_mpi_free(&e); mbedtls_mpi_free(&check);
  return rc;
}

/* ---- sessions ---- */
static void release(session *s) {
  if (s->ecdh) psa_destroy_key(s->ecdh);
  memset(s, 0, sizeof *s);
}
static session *find(const px_env *e, const uint8_t id[32]) {
  for (size_t i = 0; i < PX_SESSIONS; i++) {
    session *s = &sessions[i];
    if (!s->used || memcmp(s->id, id, 32)) continue;
    if (!s->accepted && e->ms(e->ctx) - s->start > RPC_SESSION_MS) {
      release(s);
      return NULL;
    }
    return s;
  }
  return NULL;
}
static session *find_accepted(const uint8_t t[PEER_V1_TRANSCRIPT_LEN], int sender) {
  for (size_t i = 0; i < PX_SESSIONS; i++) {
    session *s = &sessions[i];
    if (s->used && s->accepted && !memcmp(s->transcript, t, PEER_V1_TRANSCRIPT_LEN) &&
        !memcmp(s->member, t + T_MEMBER + (sender ? 0 : 32), 32))
      return s;
  }
  return NULL;
}
/* Our member/category/challenge/ephemeral occupy exactly one endpoint slot. */
static const char *local_slot(const session *s, const uint8_t *t, uint8_t hash[32],
                              int *sender) {
  if (peer_v1_hash(t, PEER_V1_TRANSCRIPT_LEN, pin.app, hash) ||
      memcmp(t + T_RUN, pin.run, 32))
    return "transcript outside pinned run";
  *sender = !memcmp(t + T_MEMBER, s->member, 32);
  if (!*sender && memcmp(t + T_MEMBER + 32, s->member, 32))
    return "local member missing from transcript";
  size_t o = *sender ? 0 : 32;
  if (memcmp(t + T_CATEGORY + o, pin.category, 32) ||
      memcmp(t + T_CHALLENGE + o, s->challenge, 32) ||
      memcmp(t + T_EPHEMERAL + (*sender ? 0 : 65), s->ephemeral, 65))
    return "local challenge, ephemeral or category mismatch";
  return NULL;
}

/* ---- chain policy ---- */
static const char *read_view(const px_env *e, const char *tag, const uint8_t *hash,
                             const uint8_t local[32], const uint8_t peer[32],
                             const uint8_t scope[32], chain_view *v) {
  size_t n = 0;
  if (chain_view_call(local, peer, scope, call, sizeof call) ||
      e->eth_call(e->ctx, tag, hash, call, chain_view_call_len(), raw_view,
                  sizeof raw_view, &n) ||
      chain_view_decode(raw_view, n, v))
    return "chain view unavailable";
  if (memcmp(v->codehash, pin.runtime, 32)) return "application runtime differs";
  return NULL;
}
/* The IAT carries no issue time, so evidence exists only inside the request's
 * contract window: latest block time < validUntil <= latest + 60. */
static const char *request_window(const px_env *e, const uint8_t *r) {
  static const uint8_t none[32];
  uint64_t until = be64(r + R_VALID_UNTIL + 24);
  const char *why = read_view(e, "latest", NULL, none, none, none, &latest);
  if (why) return why;
  return until > latest.timestamp && until <= latest.timestamp + 60
             ? NULL : "request outside its validity window";
}
static int fresh(const chain_view *v, uint64_t now) {
  return v->timestamp <= now + 30 && now - v->timestamp <= RPC_MAX_VIEW_AGE;
}
static int local_ok(const chain_member *m) {
  return m->active && !m->revoked && m->enabled &&
         !memcmp(m->category, pin.category, 32) &&
         !memcmp(m->family, pin.family, 32) && !memcmp(m->policy, pin.policy, 32) &&
         !memcmp(m->key_hash, identity_hash, 32);
}
/* Latest block time is the clock; the finalized view authorizes. */
static const char *local_policy(const px_env *e, const uint8_t member[32],
                                const uint8_t scope[32]) {
  const char *why;
  if (!identity) return "no admitted identity key";
  if ((why = read_view(e, "latest", NULL, member, member, scope, &latest)) ||
      (why = read_view(e, "finalized", NULL, member, member, scope, &finalized)))
    return why;
  if (latest.paused || finalized.paused) return "application paused";
  if (!fresh(&finalized, latest.timestamp)) return "finalized view stale";
  if (!local_ok(&finalized.local)) return "local member key not active in finalized policy";
  if (!zero(scope, 32) && memcmp(scope, pin.category, 32)) return "scope outside local category";
  if (zero(scope, 32) && !finalized.local.overall) return "category not overall eligible";
  return NULL;
}
/* Mirrors dstack Web3ChainPolicy.peer_key: the peer's admitted key, family and
 * category at the transcript's finalized policy block and at the latest
 * finalized block, with our own retained key active in both. */
static const char *peer_policy(const px_env *e, const uint8_t *t, int sender,
                               const uint8_t local[32], const uint8_t *key,
                               size_t key_len, uint8_t pub[65], int *k1) {
  const uint8_t *peer = t + T_MEMBER + (sender ? 32 : 0);
  const uint8_t *peer_category = t + T_CATEGORY + (sender ? 32 : 0);
  const uint8_t *scope = t + T_SCOPE;
  uint8_t key_hash[32];
  const char *why;
  if (!identity) return "no admitted identity key";
  if ((why = read_view(e, "latest", NULL, local, peer, scope, &latest)) ||
      (why = read_view(e, "finalized", NULL, local, peer, scope, &finalized)) ||
      (why = read_view(e, NULL, t + T_BLOCK_HASH, local, peer, scope, &selected)))
    return why;
  uint64_t now = latest.timestamp;
  if (latest.paused || finalized.paused || selected.paused) return "application paused";
  if (be64(t + T_EXPIRY) <= now) return "transcript expired";
  if (selected.number != be64(t + T_BLOCK) || finalized.number < selected.number)
    return "policy block not finalized";
  if (!fresh(&selected, now) || !fresh(&finalized, now)) return "policy view stale";
  if (!local_ok(&selected.local) || !local_ok(&finalized.local))
    return "local member key not active in finalized policy";
  const chain_member *p = &selected.peer, *f = &finalized.peer;
  rpc_keccak(key, key_len, key_hash);
  if (!p->active || p->revoked || !f->active || f->revoked ||
      memcmp(p->category, peer_category, 32) || memcmp(f->category, peer_category, 32) ||
      memcmp(p->key_hash, key_hash, 32) || memcmp(f->key_hash, key_hash, 32))
    return "peer key not retained in finalized admission";
  if (!memcmp(p->family, pin.dstack, 32)) {
    if (key_len != 33 || expand_k1(key, pub)) return "peer key differs from family";
    *k1 = 1;
  } else if (!memcmp(p->family, pin.pixel, 32) || !memcmp(p->family, pin.family, 32)) {
    if (key_len != 65 || key[0] != 4) return "peer key differs from family";
    memcpy(pub, key, 65);
    *k1 = 0;
  } else {
    return "unknown peer family";
  }
  if (zero(scope, 32)) {
    if (t[T_ACTION] != 1 && (!p->overall || !selected.local.overall))
      return "category not overall eligible";
  } else if (memcmp(scope, pin.category, 32) || memcmp(peer_category, pin.category, 32)) {
    return "category scope requires the same category";
  }
  return NULL;
}
static const char *committed(const chain_keys *k, uint8_t custody[65],
                             uint8_t application[65]) {
  if (!k->custody_committed || !k->application_committed || k->epoch != 1)
    return "scope commitment not active";
  memcpy(custody, k->custody, 65);
  memcpy(application, k->application, 65);
  return NULL;
}

/* ---- commands ---- */
const char *px_identity_renew(uint8_t public_key[65]) {
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  size_t n = 0;
  /* Everything bound to the old identity goes, before any step that can fail. */
  for (size_t i = 0; i < PX_SESSIONS; i++) release(&sessions[i]);
  memset(sent, 0, sizeof sent);
  memset(received, 0, sizeof received);
  memset(imported, 0, sizeof imported);
  sent_next = received_next = 0;
  if (identity) psa_destroy_key(identity);
  identity = 0;
  memset(identity_public, 0, 65);
  memset(identity_hash, 0, 32);
  if (load_pins()) return "policy pins malformed";
  psa_set_key_lifetime(&a, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                               PSA_KEY_PERSISTENCE_VOLATILE, SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a, 256);
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_HASH);
  psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_status_t st = psa_generate_key(&a, &identity);
  psa_reset_key_attributes(&a);
  if (st != PSA_SUCCESS ||
      psa_export_public_key(identity, identity_public, 65, &n) != PSA_SUCCESS ||
      n != 65) {
    if (identity) psa_destroy_key(identity);
    identity = 0;
    return "identity key generation failed";
  }
  rpc_keccak(identity_public, 65, identity_hash);
  memcpy(public_key, identity_public, 65);
  return NULL;
}

const char *px_admission(const px_env *e, const uint8_t *request, size_t n,
                         const uint8_t signer[65], const uint8_t signature[64],
                         uint8_t context[32]) {
  if (!identity || n != APPLICATION_V1_REQUEST_LEN || request[31] > 1 ||
      memcmp(request + R_CATEGORY, pin.category, 32) ||
      admission_v1_validate(request, n, identity_public, signer, signature, context))
    return "admission request rejected";
  return request_window(e, request);
}

const char *px_prepare(const px_env *e, const uint8_t member[32],
                       uint8_t out[PX_PREPARED_LEN]) {
  session *s = &sessions[0];
  if (!identity || zero(member, 32)) return "no admitted identity key";
  for (size_t i = 0; i < PX_SESSIONS; i++) {
    if (!sessions[i].used) { s = &sessions[i]; break; }
    if (sessions[i].start < s->start) s = &sessions[i];
  }
  release(s);
  if (psa_generate_random(s->id, 32) != PSA_SUCCESS ||
      psa_generate_random(s->challenge, 32) != PSA_SUCCESS || zero(s->challenge, 32) ||
      scope_session_recipient_create(&s->ecdh, s->ephemeral)) {
    release(s);
    return "session key generation failed";
  }
  memcpy(s->member, member, 32);
  s->start = e->ms(e->ctx);
  s->used = 1;
  memcpy(out, s->id, 32);
  memcpy(out + 32, s->challenge, 32);
  memcpy(out + 64, s->ephemeral, 65);
  memcpy(out + 129, member, 32);
  return NULL;
}

const char *px_propose(const px_env *e, const uint8_t id[32], const uint8_t t[520],
                       const uint8_t *key, size_t key_len, uint8_t hash[32],
                       uint8_t signature[64]) {
  uint8_t pub[65];
  int sender, k1;
  const char *why;
  session *s = find(e, id);
  if (!s || s->accepted) return "missing or expired local challenge";
  if ((why = local_slot(s, t, hash, &sender)) ||
      (why = peer_policy(e, t, sender, s->member, key, key_len, pub, &k1)))
    return why;
  if (s->proposed) {
    if (memcmp(s->hash, hash, 32) || s->peer_len != key_len ||
        memcmp(s->peer_key, key, key_len))
      return "session already proposed another transcript";
  } else {
    if (sign(t, PEER_V1_TRANSCRIPT_LEN, s->signature)) return "signing failed";
    memcpy(s->hash, hash, 32);
    memcpy(s->peer_key, key, key_len);
    memcpy(s->transcript, t, PEER_V1_TRANSCRIPT_LEN);
    s->peer_len = key_len;
    s->proposed = 1;
  }
  memcpy(signature, s->signature, 64);
  return NULL;
}

const char *px_accept(const px_env *e, const uint8_t id[32], const uint8_t t[520],
                      const uint8_t *key, size_t key_len, const uint8_t *peer_sig,
                      size_t sig_len, uint8_t hash[32], uint8_t signature[64],
                      uint8_t acceptance[64]) {
  uint8_t pub[65], receipt[121];
  int sender, k1;
  const char *why;
  session *s = find(e, id);
  if (!s || s->accepted) return "peer challenge already consumed or expired";
  if ((why = local_slot(s, t, hash, &sender))) return why;
  if (!s->proposed || memcmp(s->hash, hash, 32) || s->peer_len != key_len ||
      memcmp(s->peer_key, key, key_len))
    return "local proposal missing or changed";
  if ((why = peer_policy(e, t, sender, s->member, key, key_len, pub, &k1))) return why;
  if (verify(pub, k1, t, PEER_V1_TRANSCRIPT_LEN, peer_sig, sig_len))
    return "peer identity signature rejected";
  memcpy(receipt, acceptance_domain, 25);
  memcpy(receipt + 25, hash, 32);
  memcpy(receipt + 57, s->member, 32);
  if (sha256(peer_sig, sig_len, receipt + 89) || sign(receipt, sizeof receipt, acceptance))
    return "signing failed";
  memcpy(signature, s->signature, 64);
  /* Consume the challenge. Only a transfer keeps its ECDH key, for one use. */
  if (t[T_ACTION] == 2) {
    s->accepted = 1;
    memcpy(s->acceptance, acceptance, 64);
  } else {
    release(s);
  }
  return NULL;
}

const char *px_transfer(const px_env *e, const uint8_t t[520],
                        const uint8_t *acceptance, size_t acceptance_len,
                        uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN], uint8_t digest[32],
                        uint8_t parcel_signature[64]) {
  uint8_t pub[65], receipt[121], custody[65], application[65], hash[32], preimage[126];
  int k1;
  const char *why;
  if (acceptance_len > 72 || sha256(t, PEER_V1_TRANSCRIPT_LEN, hash))
    return "recipient acceptance signature invalid";
  for (unsigned i = 0; i < 2; i++) {
    parcel *c = &sent[i];
    if (!c->used || memcmp(c->hash, hash, 32)) continue;
    if (c->acceptance_len != acceptance_len || memcmp(c->acceptance, acceptance, acceptance_len))
      return "transfer retry differs from released parcel";
    memcpy(envelope, c->envelope, SCOPE_SEED_ENVELOPE_LEN);
    memcpy(digest, c->digest, 32);
    memcpy(parcel_signature, c->parcel, 64);
    return NULL;
  }
  session *s = find_accepted(t, 1);
  if (!s) return "transfer lacks fresh accepted peer";
  if ((why = peer_policy(e, t, 1, s->member, s->peer_key, s->peer_len, pub, &k1)))
    return why;
  memcpy(receipt, acceptance_domain, 25);
  memcpy(receipt + 25, s->hash, 32);
  memcpy(receipt + 57, t + T_MEMBER + 32, 32);
  if (sha256(s->signature, 64, receipt + 89) ||
      verify(pub, k1, receipt, sizeof receipt, acceptance, acceptance_len))
    return "recipient acceptance signature invalid";
  if ((why = committed(&finalized.scope, custody, application))) return why;
  if (scope_custody_v1_seal(t + T_SCOPE, custody, application, s->ecdh, s->ephemeral,
                            t + T_EPHEMERAL + 65, s->hash, envelope) ||
      sha256(envelope, SCOPE_SEED_ENVELOPE_LEN, digest))
    return "installed scope differs from commitment";
  release(s);
  parcel *c = &sent[sent_next++ % 2];
  if (parcel_preimage(hash, digest, acceptance, acceptance_len, preimage) ||
      sign(preimage, sizeof preimage, parcel_signature)) {
    /* The seed left in `envelope`; never retry a release after this point. */
    memset(c, 0, sizeof *c);
    return "parcel signing failed";
  }
  *c = (parcel){.used = 1, .acceptance_len = acceptance_len, .parcel_len = 64};
  memcpy(c->hash, hash, 32);
  memcpy(c->acceptance, acceptance, acceptance_len);
  memcpy(c->envelope, envelope, SCOPE_SEED_ENVELOPE_LEN);
  memcpy(c->digest, digest, 32);
  memcpy(c->parcel, parcel_signature, 64);
  return NULL;
}

const char *px_receive(const px_env *e, const uint8_t t[520],
                       const uint8_t envelope[SCOPE_SEED_ENVELOPE_LEN],
                       const uint8_t *parcel_signature, size_t parcel_len,
                       uint8_t digest[32]) {
  uint8_t pub[65], custody[65], application[65], have_c[65], have_a[65], hash[32];
  uint8_t preimage[126];
  int k1;
  const char *why;
  if (parcel_len > 72 || sha256(t, PEER_V1_TRANSCRIPT_LEN, hash) ||
      sha256(envelope, SCOPE_SEED_ENVELOPE_LEN, digest))
    return "donor parcel receipt invalid";
  for (unsigned i = 0; i < 2; i++) {
    parcel *c = &received[i];
    if (!c->used || memcmp(c->hash, hash, 32)) continue;
    if (memcmp(c->envelope, envelope, SCOPE_SEED_ENVELOPE_LEN) || c->parcel_len != parcel_len ||
        memcmp(c->parcel, parcel_signature, parcel_len))
      return "receive retry differs from imported parcel";
    return NULL;
  }
  session *s = find_accepted(t, 0);
  if (!s) return "transfer lacks fresh accepted peer";
  if ((why = peer_policy(e, t, 0, s->member, s->peer_key, s->peer_len, pub, &k1)) ||
      (why = committed(&finalized.scope, custody, application)))
    return why;
  if (parcel_preimage(hash, digest, s->acceptance, 64, preimage) ||
      (!k1 && (parcel_len != 64 || high_s(parcel_signature))) ||
      verify(pub, k1, preimage, sizeof preimage, parcel_signature, parcel_len))
    return "donor parcel receipt invalid";
  if (!scope_custody_v1_public(t + T_SCOPE, have_c, have_a)) {
    if (!memcmp(have_c, custody, 65) && !memcmp(have_a, application, 65))
      return "scope already installed";
    if (scope_custody_v1_discard(t + T_SCOPE)) return "stale scope discard failed";
  }
  if (scope_custody_v1_open(t + T_SCOPE, custody, application, s->ecdh,
                            t + T_EPHEMERAL, s->hash, envelope))
    return "transferred seed rejected";
  release(s);
  memcpy(imported[!zero(t + T_SCOPE, 32)], digest, 32);
  parcel *c = &received[received_next++ % 2];
  *c = (parcel){.used = 1, .parcel_len = parcel_len};
  memcpy(c->hash, hash, 32);
  memcpy(c->envelope, envelope, SCOPE_SEED_ENVELOPE_LEN);
  memcpy(c->digest, digest, 32);
  memcpy(c->parcel, parcel_signature, parcel_len);
  return NULL;
}

const char *px_bootstrap(const px_env *e, const uint8_t member[32],
                         const uint8_t scope[32], uint8_t custody[65],
                         uint8_t application[65]) {
  const char *why = local_policy(e, member, scope);
  if (why) return why;
  if (finalized.scope.custody_committed || finalized.scope.application_committed)
    return "scope already committed on chain";
  if (!scope_custody_v1_public(scope, custody, application)) return NULL;
  return scope_custody_v1_bootstrap(scope, custody, application)
             ? "scope bootstrap failed" : NULL;
}

const char *px_scope_action(const px_env *e, const uint8_t member[32],
                            const uint8_t *r, size_t n, const uint8_t signer[65],
                            const uint8_t signature[64], uint8_t context[32],
                            uint8_t custody_sig[64], uint8_t application_sig[64]) {
  uint8_t custody[65], application[65];
  const uint8_t *scope = r + R_SCOPE;
  const char *why;
  if (!identity || n != APPLICATION_V1_REQUEST_LEN || (r[31] != 2 && r[31] != 3) ||
      memcmp(r + R_CATEGORY, pin.category, 32) ||
      admission_v1_validate(r, n, identity_public, signer, signature, context))
    return "scope request rejected";
  if ((why = local_policy(e, member, scope))) return why;
  uint64_t until = be64(r + R_VALID_UNTIL + 24);
  if (until <= latest.timestamp || until > latest.timestamp + 60)
    return "request outside its validity window";
  const chain_keys *k = &finalized.scope;
  if (scope_custody_v1_public(scope, custody, application) ||
      memcmp(r + R_KEY_X, custody + 1, 64) || memcmp(r + R_APP_KEY_X, application + 1, 64))
    return "request keys differ from installed scope keys";
  if (r[31] == 2 ? k->custody_committed || k->application_committed ||
                       !zero(r + R_ENVELOPE, 32)
                 : !k->custody_committed || !k->application_committed ||
                       memcmp(k->custody, custody, 65) ||
                       memcmp(k->application, application, 65) ||
                       zero(imported[!zero(scope, 32)], 32) ||
                       memcmp(r + R_ENVELOPE, imported[!zero(scope, 32)], 32))
    return "scope commitment state differs from request";
  if (scope_custody_v1_possession(scope, context, custody, application, custody_sig,
                                  application_sig) ||
      low_s(custody_sig) || low_s(application_sig))
    return "scope signing failed";
  return NULL;
}

const char *px_graffiti(const px_env *e, const uint8_t member[32],
                        const uint8_t *suffix, size_t n, uint8_t category_sig[64],
                        uint8_t overall_sig[64]) {
  uint8_t cc[65], ca[65], oc[65], oa[65];
  const char *why;
  if ((why = local_policy(e, member, pin.category)) ||
      (why = committed(&finalized.scope, cc, ca)) ||
      (why = committed(&finalized.overall, oc, oa)))
    return why;
  if (!finalized.local.overall) return "category not overall eligible";
  if (scope_custody_v1_graffiti(pin.category, cc, ca, oc, oa, suffix, n, category_sig,
                                overall_sig) ||
      low_s(category_sig) || low_s(overall_sig))
    return "graffiti signing failed";
  return NULL;
}
