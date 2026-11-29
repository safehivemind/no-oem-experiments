#ifndef RPC_POLICY_H
#define RPC_POLICY_H
/* Policy changes require a new measured firmware image. The category pins are
 * semantic labels (keccak(1, family, policy)), not this image's measurement.
 * Silicon Labs policy is NO_OEM_SILABS_SE_MEASURED_V2 (exact-parcel receipts). */
#define RPC_HOST "ethereum-sepolia-rpc.publicnode.com"
#define RPC_PATH "/"
/* SHA-256 of the reviewed publicnode.com leaf SubjectPublicKeyInfo (GTS WE1,
 * valid 2026-08-07..2026-11-05). A key rotation makes the chip fail closed. */
#define RPC_LEAF_SPKI_SHA256 "10c38c2d51b5b82fc571523a4461d096d453863138f2adb604eceb3af0fca489"
#define RPC_CHAIN_ID 11155111u
#define RPC_APPLICATION "6aa1136a52ec5f556834e35bf8b558a53a0581a4"
#define RPC_APPLICATION_RUNTIME "b0deacb6625f229f1a1ec6fc8205fcb670459c2069b18c21c37ea5a20d3ff5c2"
#define RPC_RUN_ID "b009f60120b41e2acd38109c92ffc4a62b2e7b82eb297649be4bd17a73631240"
#define RPC_SILABS_CATEGORY "882c0c9ef17a6cfbbc7feaa449da7f92d32d13e64875614de503a9af5febfb89"
#define RPC_SILABS_FAMILY "fbad068e06e4c5be7096a10bde1b56673f8036148c4217d8cce96769dde10128"
#define RPC_SILABS_POLICY "56ca66d362afd9a32790a63b3f45b79785154ebd16200075a5051af289ceaa8c"
#define RPC_PIXEL_FAMILY "4e3a291050157be3b37a3cdd1a0e0257955a39db200c140132df1f8abd9be69b"
#define RPC_DSTACK_FAMILY "a9372b482a593d12e2e8f2b5b78641238e2a0f64f863a0b9273e843e8b59cad6"
/* Local challenge/ECDH session lifetime, and maximum age of a chain view. */
#define RPC_SESSION_MS 120000u
#define RPC_MAX_VIEW_AGE 1200u
#endif
