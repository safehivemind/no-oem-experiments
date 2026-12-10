#ifndef CUSTODY_COMMON_H
#define CUSTODY_COMMON_H
#include "psa/crypto.h"
#define SEED_A 0x7120
#define SEED_B 0x7121
void hex(const char *label, const uint8_t *p, size_t n);
void read_keys(void);
void print_iat(void);
void run_console(const char *name, void (*cmd)(char));
#endif
