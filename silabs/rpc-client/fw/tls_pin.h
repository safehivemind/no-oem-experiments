#ifndef SILABS_TLS_PIN_H
#define SILABS_TLS_PIN_H
#include "mbedtls/x509_crt.h"
/* 0 if the leaf's SubjectPublicKeyInfo hashes to RPC_LEAF_SPKI_SHA256. The
 * firmware has no trusted clock, so certificate dates are not checked; this
 * pin limits the RPC endpoint to the reviewed key. */
int tls_pin_leaf(const mbedtls_x509_crt *leaf);
#endif
