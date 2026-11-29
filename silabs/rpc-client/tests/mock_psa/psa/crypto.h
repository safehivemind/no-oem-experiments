#ifndef TEST_MOCK_PSA_CRYPTO_H
#define TEST_MOCK_PSA_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
typedef uint32_t psa_key_id_t;
typedef int psa_status_t;
typedef struct { psa_key_id_t id; uint32_t lifetime, type, bits, usage, alg; }
    psa_key_attributes_t;
#define PSA_KEY_ATTRIBUTES_INIT {0}
#define PSA_SUCCESS 0
#define PSA_ERROR_DOES_NOT_EXIST (-140)
#define PSA_ALG_SHA_256 1u
#define PSA_ALG_ECDSA(hash) (0x100u | (hash))
#define PSA_ALG_GCM 0x200u
#define PSA_ALG_ECDH 0x300u
#define PSA_ALG_HMAC(hash) (0x400u | (hash))
#define PSA_KEY_PERSISTENCE_DEFAULT 1u
#define PSA_KEY_PERSISTENCE_VOLATILE 0u
#define PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(p, l) ((p) | ((l) << 8))
#define PSA_ECC_FAMILY_SECP_R1 1u
#define PSA_ECC_FAMILY_SECP_K1 2u
#define PSA_KEY_TYPE_ECC_KEY_PAIR(f) (0x7000u | (f))
#define PSA_KEY_TYPE_ECC_PUBLIC_KEY(f) (0x7100u | (f))
#define PSA_KEY_USAGE_VERIFY_HASH 64u
#define PSA_KEY_USAGE_SIGN_HASH 1u
#define PSA_KEY_USAGE_EXPORT 2u
#define PSA_KEY_USAGE_SIGN_MESSAGE 4u
#define PSA_KEY_USAGE_DERIVE 8u
#define PSA_KEY_USAGE_ENCRYPT 16u
#define PSA_KEY_USAGE_DECRYPT 32u
#define PSA_KEY_TYPE_HMAC 0x1100u
#define PSA_KEY_TYPE_AES 0x1200u
void psa_set_key_id(psa_key_attributes_t *, psa_key_id_t);
void psa_set_key_lifetime(psa_key_attributes_t *, uint32_t);
void psa_set_key_type(psa_key_attributes_t *, uint32_t);
void psa_set_key_bits(psa_key_attributes_t *, uint32_t);
void psa_set_key_usage_flags(psa_key_attributes_t *, uint32_t);
void psa_set_key_algorithm(psa_key_attributes_t *, uint32_t);
void psa_reset_key_attributes(psa_key_attributes_t *);
psa_status_t psa_get_key_attributes(psa_key_id_t, psa_key_attributes_t *);
psa_status_t psa_generate_key(const psa_key_attributes_t *, psa_key_id_t *);
psa_status_t psa_import_key(const psa_key_attributes_t *, const uint8_t *,
                            size_t, psa_key_id_t *);
psa_status_t psa_export_public_key(psa_key_id_t, uint8_t *, size_t, size_t *);
psa_status_t psa_export_key(psa_key_id_t, uint8_t *, size_t, size_t *);
psa_status_t psa_destroy_key(psa_key_id_t);
psa_status_t psa_generate_random(uint8_t *, size_t);
psa_status_t psa_aead_encrypt(psa_key_id_t, uint32_t, const uint8_t *, size_t,
                              const uint8_t *, size_t, const uint8_t *, size_t,
                              uint8_t *, size_t, size_t *);
psa_status_t psa_aead_decrypt(psa_key_id_t, uint32_t, const uint8_t *, size_t,
                              const uint8_t *, size_t, const uint8_t *, size_t,
                              uint8_t *, size_t, size_t *);
psa_status_t psa_raw_key_agreement(uint32_t, psa_key_id_t, const uint8_t *,
                                   size_t, uint8_t *, size_t, size_t *);
psa_status_t psa_mac_compute(psa_key_id_t, uint32_t, const uint8_t *, size_t,
                             uint8_t *, size_t, size_t *);
psa_status_t psa_hash_compute(uint32_t alg, const uint8_t *input,
                              size_t input_length, uint8_t *hash,
                              size_t hash_size, size_t *hash_length);
psa_status_t psa_sign_hash(psa_key_id_t key, uint32_t alg,
                           const uint8_t *hash, size_t hash_length,
                           uint8_t *signature, size_t signature_size,
                           size_t *signature_length);
psa_status_t psa_verify_hash(psa_key_id_t key, uint32_t alg,
                             const uint8_t *hash, size_t hash_length,
                             const uint8_t *signature, size_t signature_length);
#endif
