#include "custody_common.h"
#include "app_se_manager_attestation.h"
#include "em_device.h"
#include <stdio.h>
#include <string.h>

static const uint8_t MSG[] = "custody-test-2026-12-10";

void hex(const char *label, const uint8_t *p, size_t n)
{
  printf("%s=", label);
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  printf("\n");
}

static void read_key(psa_key_id_t id)
{
  psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
  uint8_t mac[32], buf[64], h[32];
  size_t n = 0;
  psa_status_t st = psa_get_key_attributes(id, &a);
  printf("id=0x%04lx get_attributes=%ld lifetime=0x%08lx type=0x%04x bits=%u usage=0x%08lx alg=0x%08lx\n",
         (unsigned long)id, (long)st, (unsigned long)psa_get_key_lifetime(&a),
         (unsigned)psa_get_key_type(&a), (unsigned)psa_get_key_bits(&a),
         (unsigned long)psa_get_key_usage_flags(&a), (unsigned long)psa_get_key_algorithm(&a));
  psa_reset_key_attributes(&a);
  st = psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), MSG, sizeof(MSG) - 1, mac, sizeof(mac), &n);
  printf("id=0x%04lx mac_compute=%ld\n", (unsigned long)id, (long)st);
  if (st == PSA_SUCCESS) hex("hmac", mac, n);
  st = psa_export_key(id, buf, sizeof(buf), &n);
  printf("id=0x%04lx export=%ld len=%u\n", (unsigned long)id, (long)st, (unsigned)n);
  if (st == PSA_SUCCESS) {
    size_t hn = 0;
    psa_status_t hs = psa_hash_compute(PSA_ALG_SHA_256, buf, n, h, sizeof(h), &hn);
    printf("hash_compute=%ld\n", (long)hs);
    hex("export_sha256", h, hn);
  }
  memset(buf, 0, sizeof(buf));
}

void read_keys(void)
{
  printf("BEGIN READ\n");
  read_key(SEED_A);
  read_key(SEED_B);
  printf("END READ\n");
}

void print_iat(void)
{
  static uint8_t nonce[32], tok[ATTESTED_TOKEN_MAX_SIZE];
  size_t len = 0;
  sl_status_t st = get_attested_token_with_nonce(nonce, sizeof(nonce), tok, sizeof(tok), &len);
  printf("iat_status=0x%lx\n", (unsigned long)st);
  if (st == SL_STATUS_OK) hex("iat", tok, len);
}

void run_console(const char *name, void (*cmd)(char))
{
  printf("\n%s boot\n", name);
  printf("init_se_manager=0x%lx\n", (unsigned long)init_se_manager());
  printf("psa_crypto_init=%ld\n", (long)psa_crypto_init());
  printf("READY\n");
  for (;;) {
    int c = getchar();
    if (c == 'I') print_iat();
    else if (c > ' ') cmd((char)c);
    if (c > ' ') printf("DONE %c\n", c);
  }
}
