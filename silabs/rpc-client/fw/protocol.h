#ifndef RPC_PROTOCOL_H
#define RPC_PROTOCOL_H
#include <stddef.h>
#include <stdint.h>
#define RPC_BODY_CAP 8192
typedef struct {
  uint8_t code[32], verifier[20], key[91];
  size_t key_len;
  uint64_t registered_at;
} rpc_member;
int rpc_unhex(const char *s, size_t n, uint8_t *out, size_t cap);
void rpc_hex(const uint8_t *in, size_t n, char *out);
/* Strict, bounded decoders. Return 0 on success, -1 on malformed input. */
int rpc_http(char *wire, size_t n, char **body, size_t *body_len);
int rpc_result(const char *json, size_t n, unsigned id, char *result,
               size_t cap);
int rpc_quantity(const char *hex, uint64_t *value);
int rpc_bool(const char *hex);
int rpc_decode_member(const char *hex, rpc_member *member);
void rpc_keccak(const uint8_t *bytes, size_t n, uint8_t out[32]);
#endif
