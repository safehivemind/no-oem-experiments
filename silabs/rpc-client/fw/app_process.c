/* Authenticated-RPC client. Serial host is an untrusted ciphertext courier.
 * The pinned RPC's answers and its WebPKI root are explicit trust anchors.
 * This firmware does not verify Ethereum consensus.
 */
#include "app_process.h"
#include "app_se_manager_attestation.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "application_v1.h"
#include "peer_exchange_v1.h"
#include "policy.h"
#include "protocol.h"
#include "psa/crypto.h"
#include "rpc_root.h"
#include "scope_selftest.h"
#include "tls_pin.h"
#include "sl_iostream.h"
#include "sl_sleeptimer.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

extern sl_iostream_t *sl_iostream_vcom_handle;
enum {
  NET_OPEN = 2,
  NET_IN = 3,
  NET_OUT = 4,
  NET_CLOSE = 5,
  NET_READ = 6,
  TOKEN = 7,
  ERROR = 10,
  READY = 11,
  CANCEL = 36,
  ATTEST_CONTEXT = 37,
  SCOPE_CRYPTO_SELFTEST = 38,
  SCOPE_CRYPTO_RESULT = 39,
  ADMISSION_SESSION_INIT = 40,
  ADMISSION_SESSION_PUBLIC = 41,
  ADMISSION_REQUEST = 42,
  PEER_PREPARE = 45,
  PEER_PREPARED = 46,
  PEER_PROPOSE = 47,
  PEER_PROPOSAL = 48,
  PEER_ACCEPT = 49,
  PEER_ACCEPTED = 50,
  SCOPE_TRANSFER = 51,
  SCOPE_ENVELOPE = 52,
  SCOPE_RECEIVE = 53,
  SCOPE_RECEIVED = 54,
  SCOPE_BOOTSTRAP = 55,
  SCOPE_PUBLIC = 56,
  SCOPE_ACTION = 57,
  SCOPE_SIGNATURES = 58,
  GRAFFITI = 59,
  GRAFFITI_SIGNED = 60
};
static uint8_t frame[2048], command[2048], rx[2048];
static size_t rxn, rxp;
static uint64_t deadline;
static int ready, poisoned;
static unsigned request_id;
static char wire[RPC_BODY_CAP + 2048], result[4098], json[5200], call_params[5100];
static mbedtls_ssl_context ssl;
static mbedtls_ssl_config conf;
static mbedtls_x509_crt ca;
static mbedtls_ctr_drbg_context rng;
static mbedtls_entropy_context entropy;

static uint64_t ms(void) {
  uint64_t value = 0;
  sl_sleeptimer_tick64_to_ms(sl_sleeptimer_get_tick_count64(), &value);
  return value;
}
static void emit(uint8_t type, const void *data, size_t n) {
  uint8_t h[3] = {type, (uint8_t)(n >> 8), (uint8_t)n};
  sl_iostream_write(sl_iostream_vcom_handle, h, 3);
  if (n)
    sl_iostream_write(sl_iostream_vcom_handle, data, n);
}
static int exact(uint8_t *b, size_t n) {
  size_t got = 0;
  while (got < n) {
    size_t r = 0;
    sl_status_t st =
        sl_iostream_read(sl_iostream_vcom_handle, b + got, n - got, &r);
    if (st != SL_STATUS_OK && st != SL_STATUS_EMPTY) {
      poisoned = 1;
      return -1;
    }
    got += r;
    if (ms() > deadline) {
      if (got)
        poisoned = 1;
      return -1;
    }
  }
  return 0;
}
static int next(uint8_t *type, size_t *len) {
  uint8_t h[3];
  if (exact(h, 3))
    return -1;
  *type = h[0];
  *len = ((size_t)h[1] << 8) | h[2];
  if (*len > sizeof frame) {
    poisoned = 1;
    return -1;
  }
  if (exact(frame, *len)) {
    poisoned = 1;
    return -1;
  }
  return 0;
}
static void fail(const char *why) {
  emit(ERROR, why, strlen(why));
  emit(READY, NULL, 0);
}
static int bio_send(void *ctx, const unsigned char *b, size_t n) {
  (void)ctx;
  if (n > 2048)
    n = 2048;
  emit(NET_OUT, b, n);
  return (int)n;
}
static int bio_recv(void *ctx, unsigned char *b, size_t n) {
  (void)ctx;
  if (rxp == rxn) {
    uint8_t t;
    size_t len;
    emit(NET_READ, NULL, 0);
    if (next(&t, &len))
      return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    if (t == NET_CLOSE)
      return 0;
    if (t != NET_IN || !len)
      return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    memcpy(rx, frame, len);
    rxn = len;
    rxp = 0;
  }
  if (n > rxn - rxp)
    n = rxn - rxp;
  memcpy(b, rx + rxp, n);
  rxp += n;
  return (int)n;
}
static int rpc(const char *method, const char *params) {
  int rc = -1, r;
  char *body;
  size_t bn, n = 0;
  unsigned id = ++request_id;
  int j = snprintf(
      json, sizeof json,
      "{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"%s\",\"params\":%s}", id,
      method, params);
  if (j < 0 || (size_t)j >= sizeof json)
    return -1;
  int q =
      snprintf(wire, sizeof wire,
               "POST " RPC_PATH " HTTP/1.1\r\nHost: " RPC_HOST
               "\r\nUser-Agent: chip-rpc-research/1\r\nContent-Type: "
               "application/json\r\nAccept-Encoding: "
               "identity\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
               j, json);
  if (q < 0 || (size_t)q >= sizeof wire)
    return -1;
  mbedtls_ssl_init(&ssl);
  mbedtls_ssl_config_init(&conf);
  mbedtls_x509_crt_init(&ca);
  mbedtls_ctr_drbg_init(&rng);
  mbedtls_entropy_init(&entropy);
  rxn = rxp = 0;
  deadline = ms() + 30000;
  if (mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy,
                            (const uint8_t *)"chip-rpc-v1", 11))
    goto out;
  if (mbedtls_x509_crt_parse_der(&ca, rpc_root_der, sizeof rpc_root_der))
    goto out;
  if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                  MBEDTLS_SSL_TRANSPORT_STREAM,
                                  MBEDTLS_SSL_PRESET_DEFAULT))
    goto out;
  mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
  mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &rng);
  if (mbedtls_ssl_setup(&ssl, &conf) ||
      mbedtls_ssl_set_hostname(&ssl, RPC_HOST))
    goto out;
  mbedtls_ssl_set_bio(&ssl, NULL, bio_send, bio_recv, NULL);
  uint8_t open[2 + sizeof RPC_HOST - 1] = {1, 187};
  memcpy(open + 2, RPC_HOST, sizeof RPC_HOST - 1);
  emit(NET_OPEN, open, sizeof open);
  if ((r = mbedtls_ssl_handshake(&ssl)) != 0) {
    char e[48];
    snprintf(e, sizeof e, "TLS handshake %d", r);
    emit(ERROR, e, strlen(e));
    goto close;
  }
  if (mbedtls_ssl_get_verify_result(&ssl))
    goto close;
  if (tls_pin_leaf(mbedtls_ssl_get_peer_cert(&ssl))) {
    emit(ERROR, "RPC leaf key not pinned", 23);
    goto close;
  }
  size_t sent = 0;
  while (sent < (size_t)q) {
    r = mbedtls_ssl_write(&ssl, (const uint8_t *)wire + sent,
                          (size_t)q - sent);
    if (r <= 0)
      goto close;
    sent += (size_t)r;
  }
  for (;;) {
    if (n == sizeof wire)
      goto close;
    r = mbedtls_ssl_read(&ssl, (uint8_t *)wire + n, sizeof wire - n);
    if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == 0)
      break;
    if (r < 0)
      goto close;
    n += (size_t)r;
  }
  if (rpc_http(wire, n, &body, &bn) ||
      rpc_result(body, bn, id, result, sizeof result))
    goto close;
  rc = 0;
close:
  mbedtls_ssl_close_notify(&ssl);
  emit(NET_CLOSE, NULL, 0);
out:
  mbedtls_ssl_free(&ssl);
  mbedtls_ssl_config_free(&conf);
  mbedtls_x509_crt_free(&ca);
  mbedtls_ctr_drbg_free(&rng);
  mbedtls_entropy_free(&entropy);
  return rc;
}
#ifdef SILABS_DIAGNOSTIC_ATTEST_CONTEXT
/* The shared application computes a 32-byte request context. The SE signs it
 * as the IAT nonce; admission compares the signed value with that request.
 * This command does not claim peer acceptance or sign an arbitrary app digest. */
static void attest_context(const uint8_t *p, size_t n) {
  uint8_t token[1024];
  size_t token_len = 0;
  if (n != 32) {
    fail("ATTEST_CONTEXT length");
    return;
  }
  if (get_attested_token_with_nonce(p, n, token, sizeof token, &token_len) !=
      SL_STATUS_OK) {
    fail("context attestation failed");
    return;
  }
  emit(TOKEN, token, token_len);
  emit(READY, NULL, 0);
}
#endif
static uint64_t env_ms(void *ctx) {
  (void)ctx;
  return ms();
}
/* `to`-less eth_call at a block tag or canonical block hash (EIP-1898). */
static int env_call(void *ctx, const char *tag, const uint8_t *hash,
                    const uint8_t *data, size_t n, uint8_t *out, size_t cap,
                    size_t *len) {
  char block[128];
  size_t p = 12, rl;
  (void)ctx;
  if (2 * n + p + sizeof block + 4 > sizeof call_params)
    return -1;
  if (hash) {
    memcpy(block, "{\"blockHash\":\"0x", 16);
    rpc_hex(hash, 32, block + 16);
    strcat(block, "\",\"requireCanonical\":true}");
  } else if (snprintf(block, sizeof block, "\"%s\"", tag) >= (int)sizeof block) {
    return -1;
  }
  memcpy(call_params, "[{\"data\":\"0x", p);
  rpc_hex(data, n, call_params + p);
  p += 2 * n;
  snprintf(call_params + p, sizeof call_params - p, "\"},%s]", block);
  if (rpc("eth_call", call_params) || (rl = strlen(result)) < 2)
    return -1;
  int got = rpc_unhex(result + 2, rl - 2, out, cap);
  if (got < 0)
    return -1;
  *len = (size_t)got;
  return 0;
}
static const px_env env = {env_call, env_ms, NULL};
static int attest(const uint8_t context[32]) {
  uint8_t token[1024];
  size_t n = 0;
  if (get_attested_token_with_nonce(context, 32, token, sizeof token, &n) !=
      SL_STATUS_OK)
    return -1;
  emit(TOKEN, token, n);
  return 0;
}
static void handle(uint8_t t, const uint8_t *p, size_t n) {
  const size_t REQ = APPLICATION_V1_REQUEST_LEN, T = 520;
  size_t k = n > T + 32 ? p[T + 32] : 0; /* PEER_ACCEPT key length */
  uint8_t out[256], context[32];
  const char *why = "bad command length";
  uint8_t type = 0;
  size_t len = 0;
  switch (t) {
  case ADMISSION_SESSION_INIT:
    if (!n) why = px_identity_renew(out);
    type = ADMISSION_SESSION_PUBLIC, len = 65;
    break;
  case ADMISSION_REQUEST:
    if (n == REQ + 65 + 64) why = px_admission(&env, p, REQ, p + REQ, p + REQ + 65, context);
    if (!why && attest(context)) why = "request attestation failed";
    break;
  case PEER_PREPARE:
    if (n == 32) why = px_prepare(&env, p, out);
    type = PEER_PREPARED, len = PX_PREPARED_LEN;
    break;
  case PEER_PROPOSE:
    if (n == 32 + T + 33 || n == 32 + T + 65)
      why = px_propose(&env, p, p + 32, p + 32 + T, n - 32 - T, out, out + 32);
    type = PEER_PROPOSAL, len = 96;
    break;
  case PEER_ACCEPT:
    if ((k == 33 || k == 65) && n > 33 + T + k)
      why = px_accept(&env, p, p + 32, p + 33 + T, k, p + 33 + T + k, n - 33 - T - k,
                      out, out + 32, out + 96);
    type = PEER_ACCEPTED, len = 160;
    break;
  case SCOPE_TRANSFER:
    if (n > T) why = px_transfer(&env, p, p + T, n - T, out, out + SCOPE_SEED_ENVELOPE_LEN,
                                 out + SCOPE_SEED_ENVELOPE_LEN + 32);
    type = SCOPE_ENVELOPE, len = SCOPE_SEED_ENVELOPE_LEN + 96;
    break;
  case SCOPE_RECEIVE:
    if (n > T + SCOPE_SEED_ENVELOPE_LEN)
      why = px_receive(&env, p, p + T, p + T + SCOPE_SEED_ENVELOPE_LEN,
                       n - T - SCOPE_SEED_ENVELOPE_LEN, out);
    type = SCOPE_RECEIVED, len = 32;
    break;
  case SCOPE_BOOTSTRAP:
    if (n == 64) why = px_bootstrap(&env, p, p + 32, out, out + 65);
    type = SCOPE_PUBLIC, len = 130;
    break;
  case SCOPE_ACTION:
    if (n == 32 + REQ + 65 + 64)
      why = px_scope_action(&env, p, p + 32, REQ, p + 32 + REQ, p + 97 + REQ, out,
                            out + 32, out + 96);
    if (!why && attest(out)) why = "request attestation failed";
    type = SCOPE_SIGNATURES, len = 160;
    break;
  case GRAFFITI:
    if (n >= 32) why = px_graffiti(&env, p, p + 32, n - 32, out, out + 64);
    type = GRAFFITI_SIGNED, len = 128;
    break;
  default:
    why = "unexpected command";
  }
  if (why) {
    fail(why);
    return;
  }
  if (type) emit(type, out, len);
  emit(READY, NULL, 0);
}
void app_process_action(void) {
  if (!ready) {
    if (sl_se_init() != SL_STATUS_OK || psa_crypto_init() != PSA_SUCCESS ||
        sl_sleeptimer_init() != SL_STATUS_OK)
      return;
    ready = 1;
    emit(READY, NULL, 0);
  }
  if (poisoned)
    return;
  uint8_t t;
  size_t n;
  deadline = ms() + 1000;
  if (next(&t, &n))
    return;
  if (t == SCOPE_CRYPTO_SELFTEST && n == 0) {
    int status = scope_crypto_selftest();
    uint8_t result = status == 0 ? 1 : (status > 1 && status < 256 ? (uint8_t)status : 0);
    emit(SCOPE_CRYPTO_RESULT, &result, 1);
    emit(READY, NULL, 0);
  }
#ifdef SILABS_DIAGNOSTIC_ATTEST_CONTEXT
  else if (t == ATTEST_CONTEXT)
    attest_context(frame, n);
#endif
  else if (t == CANCEL && n == 0)
    emit(READY, NULL, 0);
  else if (t != NET_CLOSE) {
    /* RPC traffic reuses `frame`; handlers read a private copy. */
    memcpy(command, frame, n);
    handle(t, command, n);
  }
}
