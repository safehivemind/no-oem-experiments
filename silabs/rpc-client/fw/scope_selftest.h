#ifndef SILABS_SCOPE_SELFTEST_H
#define SILABS_SCOPE_SELFTEST_H

/* Volatile PSA ECDH/HKDF/AES-GCM round trip. No persistent keys or chain state. */
int scope_crypto_selftest(void);

#endif
