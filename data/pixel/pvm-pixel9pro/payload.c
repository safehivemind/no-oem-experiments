#include "vm_payload.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hexln(const char *label, const unsigned char *b, size_t n) {
    printf("%s", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

// Microdroid calls this as the payload entry point; VM shuts down on return.
int AVmPayload_main(void) {
    printf("EDGETEE_PVM: payload entered\n");
    fflush(stdout);

    // The ONLY attestation API exposed to a payload: RKP-rooted remote attestation.
    const char challenge[] = "edge-tee-pvm-attest-v1";
    AVmAttestationResult *res = NULL;
    AVmAttestationStatus st =
        AVmPayload_requestAttestation(challenge, sizeof(challenge) - 1, &res);
    printf("EDGETEE_PVM: requestAttestation status=%d (%s)\n",
           (int)st, AVmAttestationStatus_toString(st));
    fflush(stdout);

    if (st == ATTESTATION_OK && res) {
        size_t count = AVmAttestationResult_getCertificateCount(res);
        printf("EDGETEE_PVM: cert_count=%zu\n", count);
        for (size_t i = 0; i < count; i++) {
            size_t len = AVmAttestationResult_getCertificateAt(res, i, NULL, 0);
            unsigned char *buf = malloc(len);
            AVmAttestationResult_getCertificateAt(res, i, buf, len);
            printf("EDGETEE_PVM: CERT[%zu] len=%zu\n", i, len);
            hexln("EDGETEE_PVM: CERTHEX ", buf, len);
            free(buf);
        }
        AVmAttestationResult_free(res);
    }

    // The sealing primitive that DOES work without remote attestation: a 32-byte
    // secret bound to this VM's code identity + instance. Same code => same secret.
    unsigned char secret[32];
    const char id[] = "edge-tee-node-key";
    AVmPayload_getVmInstanceSecret(id, sizeof(id) - 1, secret, sizeof(secret));
    hexln("EDGETEE_PVM: instance_secret[0:8]=", secret, 8);

    printf("EDGETEE_PVM: done\n");
    fflush(stdout);
    return 0;
}
