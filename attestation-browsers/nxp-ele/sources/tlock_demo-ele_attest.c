#include "ele_attest.h"
#include "ele_crypto.h"
#include "fsl_device_registers.h"
#include "fsl_debug_console.h"
#include <string.h>

/* On CM7 the messaging unit to ELE is MU_APPS_S3MUA. */
#define ELE_MU MU_APPS_S3MUA

int ele_attest_init(void) {
    status_t st = ELE_InitServices(ELE_MU);
    if (st != kStatus_Success) {
        PRINTF("ELE_InitServices=%d\r\n", (int)st);
        return -1;
    }
    /* TRNG must be running before ELE_Attest will work. */
    st = ELE_StartRng(ELE_MU);
    if (st != kStatus_Success) {
        PRINTF("ELE_StartRng=%d\r\n", (int)st);
        return -2;
    }
    return 0;
}

int ele_attest_get(const uint8_t nonce[ELE_ATTEST_NONCE_BYTES],
                   uint8_t response[ELE_ATTEST_RESPONSE_BYTES]) {
    attestation_nonce_t n;
    /* nonce is 4 × uint32, little-endian per the SDK struct. */
    memcpy(&n.nonce_word_1, nonce + 0,  4);
    memcpy(&n.nonce_word_2, nonce + 4,  4);
    memcpy(&n.nonce_word_3, nonce + 8,  4);
    memcpy(&n.nonce_word_4, nonce + 12, 4);

    memset(response, 0, ELE_ATTEST_RESPONSE_BYTES);
    status_t st = ELE_Attest(ELE_MU, n, response);
    if (st != kStatus_Success) {
        PRINTF("ELE_Attest=%d\r\n", (int)st);
        return -2;
    }
    return 0;
}
