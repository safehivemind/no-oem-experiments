/* STM32U385 DUA EAT attestation responder.
 *
 * Speaks the firmware<->host wire contract in ../PROTOCOL.md:
 *   HELLO              -> HELLO <uid_hex>
 *   LEAF               -> LEAF  <pack2_512B_hex>   (raw PACK2; host reconstructs leaf)
 *   ATTEST <nonce_hex> -> ATTEST <eat_cose_hex>    (COSE_Sign1, ES256, signed by DUA_USER_FU)
 *
 * The EAT (PROTOCOL §2) is a hand-rolled CBOR claim map; the COSE_Sign1 is
 * signed by the wrapped DUA_USER_FU P-256 key via the STM32 Key Wrap Engine
 * PSA opaque driver (same import/sign path as the shipped Initial_Attestation_KWE
 * example). USART1 PA9/PA10 @115200 = ST-LINK VCP, register-level like ../firmware. */
#include <string.h>
#include "main.h"
#include "crypto.h"
#include "kwe_psa_driver_interface.h"

#define PSA_KWE_ECC_KEY_ID_DUA_USER_FU ((psa_key_id_t)0x3ffffffEU)
#define DUA_USER_BITS                  (256U)
#define PACK2_ADDR                     (CERT_CHIP_PACK2_ADDR)
#define PACK2_SIZE                     (CERT_CHIP_PACK2_SIZE)   /* 512 */

/* DUA_USER_FU wrapped private key, exported on-board with RSS (see provision.sh).
 * Placed in its own flash region by the linker; build fails to be useful until
 * the real blob replaces the 1-byte placeholder in ../Wrapped_Keys/. */
asm(".section .wrapped_keys,\"a\";"
    ".incbin \"../../Wrapped_Keys/DUA_USFU_DHUK_Sign_NS_Priv.bin\";");
extern const uint8_t __wrapped_keys_start__;

static void SystemClock_Config(void);
void Error_Handler(void);

/* ---- USART1 (PA9 TX / PA10 RX), register level, AF7, 115200 8N1 ---- */
static void uart_init(void) {
  RCC->AHB2ENR1 |= RCC_AHB2ENR1_GPIOAEN;
  RCC->APB2ENR  |= RCC_APB2ENR_USART1EN;
  (void)RCC->APB2ENR;
  GPIOA->MODER &= ~((3u << (9 * 2)) | (3u << (10 * 2)));
  GPIOA->MODER |=  ((2u << (9 * 2)) | (2u << (10 * 2)));
  GPIOA->AFR[1] &= ~((0xFu << ((9 - 8) * 4)) | (0xFu << ((10 - 8) * 4)));
  GPIOA->AFR[1] |=  ((7u   << ((9 - 8) * 4)) | (7u   << ((10 - 8) * 4)));
  USART1->BRR = (SystemCoreClock + 57600u) / 115200u;
  USART1->CR1 = USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
}
static void uart_tx(uint8_t b) { while (!(USART1->ISR & USART_ISR_TXE_TXFNF)) {} USART1->TDR = b; }
static uint8_t uart_rx(void)   { while (!(USART1->ISR & USART_ISR_RXNE_RXFNE)) {} return (uint8_t)USART1->RDR; }
static void uart_puts(const char *s) { while (*s) uart_tx((uint8_t)*s++); }
static const char HEX[] = "0123456789abcdef";
static void uart_hex(const uint8_t *d, unsigned n) {
  for (unsigned i = 0; i < n; i++) { uart_tx(HEX[d[i] >> 4]); uart_tx(HEX[d[i] & 15]); }
}

/* read a line into buf (no newline), returns length */
static unsigned read_line(char *buf, unsigned max) {
  unsigned n = 0;
  for (;;) {
    uint8_t c = uart_rx();
    if (c == '\r') continue;
    if (c == '\n') { buf[n] = 0; return n; }
    if (n + 1 < max) buf[n++] = (char)c;
  }
}
static int hex2bin(const char *s, unsigned slen, uint8_t *out, unsigned outlen) {
  if (slen != outlen * 2) return 0;
  for (unsigned i = 0; i < outlen; i++) {
    int hi, lo;
    char a = s[2 * i], b = s[2 * i + 1];
    hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 : (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
    lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 : (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
    if (hi < 0 || lo < 0) return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 1;
}

/* ---- minimal CBOR writer ---- */
typedef struct { uint8_t *p; uint8_t *end; } cb_t;
static void cb_byte(cb_t *c, uint8_t b) { if (c->p < c->end) *c->p = b; c->p++; }
static void cb_head(cb_t *c, uint8_t major, uint64_t val) {
  major <<= 5;
  if (val < 24) cb_byte(c, major | (uint8_t)val);
  else if (val < 256) { cb_byte(c, major | 24); cb_byte(c, (uint8_t)val); }
  else if (val < 65536) { cb_byte(c, major | 25); cb_byte(c, val >> 8); cb_byte(c, val); }
  else { cb_byte(c, major | 26); cb_byte(c, val >> 24); cb_byte(c, val >> 16); cb_byte(c, val >> 8); cb_byte(c, val); }
}
static void cb_uint(cb_t *c, uint64_t v)  { cb_head(c, 0, v); }
static void cb_nint(cb_t *c, uint64_t v)  { cb_head(c, 1, v - 1); }       /* -v */
static void cb_bytes(cb_t *c, const uint8_t *d, unsigned n) { cb_head(c, 2, n); for (unsigned i = 0; i < n; i++) cb_byte(c, d[i]); }
static void cb_text(cb_t *c, const char *s) { unsigned n = strlen(s); cb_head(c, 3, n); for (unsigned i = 0; i < n; i++) cb_byte(c, (uint8_t)s[i]); }
static void cb_array(cb_t *c, unsigned n) { cb_head(c, 4, n); }
static void cb_map(cb_t *c, unsigned n)   { cb_head(c, 5, n); }
static unsigned cb_len(cb_t *c, uint8_t *base) { return (unsigned)(c->p - base); }

/* Build the EAT claim map (PROTOCOL §2) into buf, return length */
static unsigned build_eat_payload(uint8_t *buf, unsigned max,
                                  const uint8_t nonce[32], const uint8_t *uid, unsigned uidlen,
                                  const uint8_t meas[32]) {
  cb_t c = { buf, buf + max };
  cb_map(&c, 4);
  cb_uint(&c, 10);   cb_bytes(&c, nonce, 32);          /* EAT nonce */
  cb_uint(&c, 256);  cb_bytes(&c, uid, uidlen);        /* UEID / instance */
  cb_uint(&c, 396);                                    /* SW components: [ {1:type,2:meas} ] */
  cb_array(&c, 1); cb_map(&c, 2);
  cb_uint(&c, 1); cb_text(&c, "U385.fw");
  cb_uint(&c, 2); cb_bytes(&c, meas, 32);
  cb_nint(&c, 75000); cb_text(&c, "PSA_IOT_PROFILE_1");/* claim key -75000 */
  return cb_len(&c, buf);
}

/* COSE Sig_structure = [ "Signature1", protected_hdr_bstr, ext_aad(empty), payload_bstr ] */
static unsigned build_sig_structure(uint8_t *buf, unsigned max,
                                    const uint8_t *prot, unsigned protlen,
                                    const uint8_t *payload, unsigned plen) {
  cb_t c = { buf, buf + max };
  cb_array(&c, 4);
  cb_text(&c, "Signature1");
  cb_bytes(&c, prot, protlen);
  cb_bytes(&c, (const uint8_t *)"", 0);
  cb_bytes(&c, payload, plen);
  return cb_len(&c, buf);
}

/* COSE_Sign1 = 18([ protected, {} (unprotected), payload_bstr, sig_bstr ]) */
static unsigned build_cose_sign1(uint8_t *buf, unsigned max,
                                 const uint8_t *prot, unsigned protlen,
                                 const uint8_t *payload, unsigned plen,
                                 const uint8_t sig[64]) {
  cb_t c = { buf, buf + max };
  cb_head(&c, 6, 18);            /* tag 18 = COSE_Sign1 */
  cb_array(&c, 4);
  cb_bytes(&c, prot, protlen);
  cb_map(&c, 0);
  cb_bytes(&c, payload, plen);
  cb_bytes(&c, sig, 64);
  return cb_len(&c, buf);
}

static uint8_t g_uid[12];
static uint8_t g_meas[32];
static psa_key_handle_t g_dua_key;

/* Measure the running firmware image: SHA-256 over [0x08000000, image_end). */
static void measure_firmware(uint8_t out[32]) {
  extern uint32_t _sidata, _sdata, _edata;
  uint32_t img_end = (uint32_t)&_sidata + ((uint32_t)&_edata - (uint32_t)&_sdata);
  size_t n;
  psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)0x08000000u,
                   img_end - 0x08000000u, out, 32, &n);
}

static void import_dua_key(void) {
  psa_key_attributes_t a = psa_key_attributes_init();
  psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_HASH);
  psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&a, DUA_USER_BITS);
  psa_set_key_lifetime(&a, PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
      PSA_KEY_PERSISTENCE_DEFAULT, PSA_CRYPTO_KWE_DRIVER_LOCATION));
  psa_set_key_id(&a, PSA_KWE_ECC_KEY_ID_DUA_USER_FU);
  if (psa_import_key(&a, &__wrapped_keys_start__, DUA_USER_BITS / 8U, &g_dua_key) != PSA_SUCCESS)
    Error_Handler();
}

/* Produce a COSE_Sign1 EAT for the given nonce. Returns length, 0 on failure. */
static unsigned do_attest(const uint8_t nonce[32], uint8_t *cose, unsigned coselen) {
  static const uint8_t prot[] = { 0xA1, 0x01, 0x26 }; /* {1: -7} = ES256 */
  static uint8_t payload[256], sigstruct[320];
  uint8_t digest[32], sig[64];
  size_t plen, slen, dlen;

  plen = build_eat_payload(payload, sizeof(payload), nonce, g_uid, sizeof(g_uid), g_meas);
  slen = build_sig_structure(sigstruct, sizeof(sigstruct), prot, sizeof(prot), payload, plen);

  if (psa_hash_compute(PSA_ALG_SHA_256, sigstruct, slen, digest, 32, &dlen) != PSA_SUCCESS) return 0;
  psa_status_t st = psa_sign_hash(g_dua_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                                  digest, 32, sig, sizeof(sig), &slen);
  if (st != PSA_SUCCESS || slen != 64) {
    extern volatile uint32_t g_dbg_wait, g_dbg_pka_cr, g_dbg_pka_sr;
    const char *lbl[3] = { "DBG wait=0x", " pka_cr=0x", " pka_sr=0x" };
    uint32_t vals[3] = { g_dbg_wait, g_dbg_pka_cr, g_dbg_pka_sr };
    for (int k=0;k<3;k++){ uart_puts(lbl[k]); uint8_t x[4]={(uint8_t)(vals[k]>>24),(uint8_t)(vals[k]>>16),(uint8_t)(vals[k]>>8),(uint8_t)vals[k]}; uart_hex(x,4); }
    uart_puts("\r\n");
    return 0;
  }
  return build_cose_sign1(cose, coselen, prot, sizeof(prot), payload, plen, sig);
}

int main(void) {
  HAL_Init();
  SystemClock_Config();
  HAL_ICACHE_Disable();
  HAL_ICACHE_ConfigAssociativityMode(ICACHE_1WAY);
  HAL_ICACHE_Enable();
  uart_init();
  if (psa_crypto_init() != PSA_SUCCESS) Error_Handler();

  memcpy(g_uid, (const void *)UID_BASE, sizeof(g_uid));
  measure_firmware(g_meas);
  import_dua_key();

  uart_puts("\r\n=== STM32U385 DUA EAT responder ===\r\nREADY\r\n");

  static char line[160];
  static uint8_t cose[384], nonce[32];
  for (;;) {
    unsigned n = read_line(line, sizeof(line));
    if (n == 5 && !memcmp(line, "HELLO", 5)) {
      uart_puts("HELLO "); uart_hex(g_uid, sizeof(g_uid)); uart_puts("\r\n");
    } else if (n == 4 && !memcmp(line, "LEAF", 4)) {
      uart_puts("LEAF "); uart_hex((const uint8_t *)PACK2_ADDR, PACK2_SIZE); uart_puts("\r\n");
    } else if (n > 7 && !memcmp(line, "ATTEST ", 7)) {
      if (!hex2bin(line + 7, n - 7, nonce, 32)) { uart_puts("ERR bad nonce\r\n"); continue; }
      unsigned cl = do_attest(nonce, cose, sizeof(cose));
      if (!cl || cl > sizeof(cose)) { uart_puts("ERR attest failed\r\n"); continue; }
      uart_puts("ATTEST "); uart_hex(cose, cl); uart_puts("\r\n");
    } else {
      uart_puts("ERR unknown command\r\n");
    }
  }
}

void SystemClock_Config(void) {
  RCC_OscInitTypeDef osc = {0};
  RCC_ClkInitTypeDef clk = {0};
  if (HAL_PWREx_ConfigSupply(PWR_SMPS_SUPPLY) != HAL_OK) Error_Handler();
  __HAL_RCC_PWR_CLK_ENABLE();
  HAL_RCCEx_EpodBoosterClkConfig(RCC_EPODBOOSTER_SOURCE_MSIS, RCC_EPODBOOSTER_DIV1);
  HAL_PWREx_EnableEpodBooster();
  if (HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1) != HAL_OK) while (1);
  __HAL_FLASH_SET_LATENCY(FLASH_LATENCY_2);
  osc.OscillatorType = RCC_OSCILLATORTYPE_MSIS;
  osc.MSISState = RCC_MSI_ON;
  osc.MSISSource = RCC_MSI_RC0;
  osc.MSISDiv = RCC_MSI_DIV1;
  if (HAL_RCC_OscConfig(&osc) != HAL_OK) while (1);
  clk.ClockType = RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2 | RCC_CLOCKTYPE_PCLK3;
  clk.SYSCLKSource = RCC_SYSCLKSOURCE_MSIS;
  clk.AHBCLKDivider = RCC_SYSCLK_DIV1;
  clk.APB1CLKDivider = RCC_HCLK_DIV1;
  clk.APB2CLKDivider = RCC_HCLK_DIV1;
  clk.APB3CLKDivider = RCC_HCLK_DIV1;
  if (HAL_RCC_ClockConfig(&clk, FLASH_LATENCY_2) != HAL_OK) while (1);
}

void Error_Handler(void) {
  uart_puts("ERR fatal\r\n");
  while (1) {}
}

#ifdef USE_FULL_ASSERT
void assert_failed(uint8_t *file, uint32_t line) { (void)file; (void)line; while (1) {} }
#endif
