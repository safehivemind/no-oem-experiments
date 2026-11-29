/* Bounded HTTP/JSON-RPC/ABI decoding for the chip. No heap allocation. */
#include "protocol.h"
#include <limits.h>
#include <string.h>
static int digit(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}
int rpc_unhex(const char *s, size_t n, uint8_t *out, size_t cap) {
  if (n % 2 || n / 2 > cap)
    return -1;
  for (size_t i = 0; i < n; i += 2) {
    int a = digit(s[i]), b = digit(s[i + 1]);
    if (a < 0 || b < 0)
      return -1;
    out[i / 2] = (uint8_t)(16 * a + b);
  }
  return (int)(n / 2);
}
void rpc_hex(const uint8_t *in, size_t n, char *out) {
  const char *h = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = h[in[i] >> 4];
    out[2 * i + 1] = h[in[i] & 15];
  }
  out[2 * n] = 0;
}
static int eq(const char *a, size_t n, const char *b) {
  if (strlen(b) != n)
    return 0;
  for (size_t i = 0; i < n; i++) {
    char c = a[i];
    if (c >= 'A' && c <= 'Z')
      c += 32;
    if (c != b[i])
      return 0;
  }
  return 1;
}
static size_t line_end(const char *s, size_t n, size_t p) {
  while (p + 1 < n) {
    if (s[p] == '\r' && s[p + 1] == '\n')
      return p;
    p++;
  }
  return n;
}
int rpc_http(char *w, size_t n, char **body, size_t *bn) {
  size_t end = line_end(w, n, 0), p;
  int cl_seen = 0, chunked = 0;
  size_t cl = 0;
  if (end < 12 || end == n ||
      (memcmp(w, "HTTP/1.1 200", 12) && memcmp(w, "HTTP/1.0 200", 12)))
    return -1;
  if (end > 12 && w[12] != ' ')
    return -1;
  p = end + 2;
  for (;;) {
    end = line_end(w, n, p);
    if (end == n)
      return -1;
    if (end == p) {
      p += 2;
      break;
    }
    size_t c = p;
    while (c < end && w[c] != ':')
      c++;
    if (c == end)
      return -1;
    size_t v = c + 1;
    while (v < end && (w[v] == ' ' || w[v] == '\t'))
      v++;
    size_t ve = end;
    while (ve > v && (w[ve - 1] == ' ' || w[ve - 1] == '\t'))
      ve--;
    if (eq(w + p, c - p, "content-length")) {
      if (cl_seen++ || v == ve)
        return -1;
      for (size_t i = v; i < ve; i++) {
        if (w[i] < '0' || w[i] > '9' || cl > RPC_BODY_CAP / 10)
          return -1;
        cl = cl * 10 + (size_t)(w[i] - '0');
      }
      if (cl > RPC_BODY_CAP)
        return -1;
    } else if (eq(w + p, c - p, "transfer-encoding")) {
      if (chunked++ || !eq(w + v, ve - v, "chunked"))
        return -1;
    } else if (eq(w + p, c - p, "content-encoding") &&
               !eq(w + v, ve - v, "identity"))
      return -1;
    p = end + 2;
  }
  if (cl_seen && chunked)
    return -1;
  *body = w + p;
  if (!chunked) {
    if (!cl_seen || cl != n - p)
      return -1;
    *bn = cl;
    return 0;
  }
  size_t dest = p, start = p;
  for (;;) {
    end = line_end(w, n, p);
    if (end == n || end == p || end - p > 8)
      return -1;
    size_t len = 0;
    for (size_t i = p; i < end; i++) {
      int d = digit(w[i]);
      if (d < 0 || len > RPC_BODY_CAP / 16)
        return -1;
      len = len * 16 + (size_t)d;
    }
    p = end + 2;
    if (!len) {
      if (p + 2 != n || w[p] != '\r' || w[p + 1] != '\n')
        return -1;
      *bn = dest - start;
      return 0;
    }
    if (len > n - p || n - p - len < 2 || len > RPC_BODY_CAP - (dest - start) ||
        w[p + len] != '\r' || w[p + len + 1] != '\n')
      return -1;
    memmove(w + dest, w + p, len);
    dest += len;
    p += len + 2;
  }
}
static void ws(const char *s, size_t n, size_t *p) {
  while (*p < n &&
         (s[*p] == ' ' || s[*p] == '\n' || s[*p] == '\r' || s[*p] == '\t'))
    (*p)++;
}
static int str(const char *s, size_t n, size_t *p, const char **v,
               size_t *len) {
  if (*p >= n || s[(*p)++] != '"')
    return -1;
  size_t a = *p;
  while (*p < n && s[*p] != '"') {
    if ((unsigned char)s[*p] < 32 || s[*p] == '\\')
      return -1;
    (*p)++;
  }
  if (*p == n)
    return -1;
  *v = s + a;
  *len = *p - a;
  (*p)++;
  return 0;
}
int rpc_result(const char *s, size_t n, unsigned id, char *out, size_t cap) {
  size_t p = 0;
  unsigned seen = 0;
  ws(s, n, &p);
  if (p == n || s[p++] != '{')
    return -1;
  for (;;) {
    const char *k, *v;
    size_t kl, vl;
    ws(s, n, &p);
    if (str(s, n, &p, &k, &kl))
      return -1;
    ws(s, n, &p);
    if (p == n || s[p++] != ':')
      return -1;
    ws(s, n, &p);
    unsigned bit = kl == 7 && !memcmp(k, "jsonrpc", 7)  ? 1
                   : kl == 2 && !memcmp(k, "id", 2)     ? 2
                   : kl == 6 && !memcmp(k, "result", 6) ? 4
                                                        : 0;
    if (!bit || (seen & bit))
      return -1;
    seen |= bit;
    if (bit == 2) {
      unsigned got = 0;
      size_t a = p;
      while (p < n && s[p] >= '0' && s[p] <= '9') {
        if (got > UINT_MAX / 10 - 1)
          return -1;
        got = got * 10 + (unsigned)(s[p++] - '0');
      }
      if (p == a || (p - a > 1 && s[a] == '0') || got != id)
        return -1;
    } else {
      if (str(s, n, &p, &v, &vl))
        return -1;
      if (bit == 1) {
        if (vl != 3 || memcmp(v, "2.0", 3))
          return -1;
      } else {
        if (vl < 2 || vl >= cap || v[0] != '0' || v[1] != 'x')
          return -1;
        for (size_t i = 2; i < vl; i++)
          if (digit(v[i]) < 0)
            return -1;
        memcpy(out, v, vl);
        out[vl] = 0;
      }
    }
    ws(s, n, &p);
    if (p == n)
      return -1;
    char c = s[p++];
    if (c == '}')
      break;
    if (c != ',')
      return -1;
  }
  ws(s, n, &p);
  return p == n && seen == 7 ? 0 : -1;
}
int rpc_quantity(const char *s, uint64_t *v) {
  size_t n = strlen(s);
  *v = 0;
  if (n < 3 || n > 18 || s[0] != '0' || s[1] != 'x' || (n > 3 && s[2] == '0'))
    return -1;
  for (size_t i = 2; i < n; i++) {
    int d = digit(s[i]);
    if (d < 0)
      return -1;
    *v = (*v << 4) | (unsigned)d;
  }
  return 0;
}
int rpc_bool(const char *s) {
  if (strlen(s) != 66 || memcmp(s, "0x", 2))
    return -1;
  for (size_t i = 2; i < 65; i++)
    if (s[i] != '0')
      return -1;
  return s[65] == '1' ? 1 : s[65] == '0' ? 0 : -1;
}
static int word(const uint8_t *p, uint64_t *v) {
  for (int i = 0; i < 24; i++)
    if (p[i])
      return -1;
  *v = 0;
  for (int i = 24; i < 32; i++)
    *v = (*v << 8) | p[i];
  return 0;
}
int rpc_decode_member(const char *s, rpc_member *m) {
  uint8_t b[2048];
  size_t sl = strlen(s);
  if (sl < 2 || memcmp(s, "0x", 2))
    return -1;
  int z = rpc_unhex(s + 2, sl - 2, b, sizeof b);
  if (z < 224)
    return -1;
  size_t n = (size_t)z;
  uint64_t ko, uo, kn, un;
  if (word(b + 64, &ko) || word(b + 96, &uo) ||
      word(b + 128, &m->registered_at))
    return -1;
  if (ko != 160 || ko > n - 32 || word(b + ko, &kn) ||
      (kn != 33 && kn != 65 && kn != 91))
    return -1;
  size_t padded = ((size_t)kn + 31) & ~(size_t)31;
  if (uo != ko + 32 + padded || uo > n - 32 || word(b + uo, &un) || un > 1024 ||
      uo + 32 + ((un + 31) & ~(uint64_t)31) != n)
    return -1;
  for (size_t i = 0; i < 12; i++)
    if (b[32 + i])
      return -1;
  for (size_t i = (size_t)kn; i < padded; i++)
    if (b[ko + 32 + i])
      return -1;
  for (size_t i = (size_t)(uo + 32 + un); i < n; i++)
    if (b[i])
      return -1;
  if (!m->registered_at)
    return -1;
  memcpy(m->code, b, 32);
  memcpy(m->verifier, b + 44, 20);
  memcpy(m->key, b + ko + 32, (size_t)kn);
  m->key_len = (size_t)kn;
  return 0;
}
/* Keccak-f[1600], Ethereum padding (0x01, not SHA3's 0x06). */
static uint64_t rol(uint64_t x, unsigned n) {
  return n ? (x << n) | (x >> (64 - n)) : x;
}
static void perm(uint64_t a[25]) {
  static const uint64_t rc[24] = {1,
                                  0x8082,
                                  0x800000000000808aULL,
                                  0x8000000080008000ULL,
                                  0x808b,
                                  0x80000001,
                                  0x8000000080008081ULL,
                                  0x8000000000008009ULL,
                                  0x8a,
                                  0x88,
                                  0x80008009,
                                  0x8000000a,
                                  0x8000808b,
                                  0x800000000000008bULL,
                                  0x8000000000008089ULL,
                                  0x8000000000008003ULL,
                                  0x8000000000008002ULL,
                                  0x8000000000000080ULL,
                                  0x800a,
                                  0x800000008000000aULL,
                                  0x8000000080008081ULL,
                                  0x8000000000008080ULL,
                                  0x80000001,
                                  0x8000000080008008ULL};
  static const unsigned r[25] = {0,  1, 62, 28, 27, 36, 44, 6,  55,
                                 20, 3, 10, 43, 25, 39, 41, 45, 15,
                                 21, 8, 18, 2,  61, 56, 14};
  for (int round = 0; round < 24; round++) {
    uint64_t c[5], d[5], b[25];
    for (int x = 0; x < 5; x++)
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (int x = 0; x < 5; x++)
      d[x] = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
    for (int y = 0; y < 5; y++)
      for (int x = 0; x < 5; x++)
        b[y + 5 * ((2 * x + 3 * y) % 5)] =
            rol(a[x + 5 * y] ^ d[x], r[x + 5 * y]);
    for (int y = 0; y < 5; y++)
      for (int x = 0; x < 5; x++)
        a[x + 5 * y] =
            b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
    a[0] ^= rc[round];
  }
}
void rpc_keccak(const uint8_t *b, size_t n, uint8_t out[32]) {
  uint64_t a[25] = {0};
  size_t p = 0;
  while (n--) {
    a[p / 8] ^= (uint64_t)*b++ << (8 * (p % 8));
    if (++p == 136) {
      perm(a);
      p = 0;
    }
  }
  a[p / 8] ^= (uint64_t)1 << (8 * (p % 8));
  a[16] ^= 0x8000000000000000ULL;
  perm(a);
  for (size_t i = 0; i < 32; i++)
    out[i] = (uint8_t)(a[i / 8] >> (8 * (i % 8)));
}
