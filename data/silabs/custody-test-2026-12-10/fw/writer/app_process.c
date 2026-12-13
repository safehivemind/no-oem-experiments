#include "app_process.h"
#include "custody_common.h"
#include "sl_psa_values.h"
#include <stdio.h>
#include <string.h>

/* verbatim from no-oem-experiments silabs/rpc-client/fw/scope_custody_v1.c */
static int import_seed(psa_key_id_t id,const uint8_t seed[32]) {
  psa_key_attributes_t a=PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t made=0;
  psa_set_key_id(&a,id);
  psa_set_key_lifetime(&a,PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                         PSA_KEY_PERSISTENCE_DEFAULT,SL_PSA_KEY_LOCATION_WRAPPED));
  psa_set_key_type(&a,PSA_KEY_TYPE_HMAC);
  psa_set_key_bits(&a,256);
  psa_set_key_usage_flags(&a,PSA_KEY_USAGE_SIGN_MESSAGE|PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&a,PSA_ALG_HMAC(PSA_ALG_SHA_256));
  psa_status_t st=psa_import_key(&a,seed,32,&made);
  psa_reset_key_attributes(&a);
  return st==PSA_SUCCESS&&made==id?0:-1;
}

static void write_key(psa_key_id_t id)
{
  uint8_t seed[32], h[32];
  size_t hn = 0;
  printf("id=0x%04lx destroy=%ld\n", (unsigned long)id, (long)psa_destroy_key(id));
  printf("id=0x%04lx generate_random=%ld\n", (unsigned long)id, (long)psa_generate_random(seed, 32));
  printf("hash_compute=%ld\n", (long)psa_hash_compute(PSA_ALG_SHA_256, seed, 32, h, 32, &hn));
  hex("seed_sha256", h, hn);
  printf("id=0x%04lx import_seed=%d\n", (unsigned long)id, import_seed(id, seed));
  memset(seed, 0, sizeof(seed));
}

static void cmd(char c)
{
  if (c == 'W') { write_key(SEED_A); write_key(SEED_B); }
  if (c == 'R') read_keys();
}

void app_process_action(void)
{
  run_console("custody-writer", cmd);
}
