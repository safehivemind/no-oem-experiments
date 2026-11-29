#include "graffiti.h"
#include <string.h>

static int valid_utf8(const uint8_t *s, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint8_t a = s[i++];
    if (a < 0x80) continue;
    if (a < 0xc2 || a > 0xf4) return 0;
    if (a < 0xe0) {
      if (i >= n || (s[i++] & 0xc0) != 0x80) return 0;
      continue;
    }
    if (i + 1 >= n) return 0;
    uint8_t b = s[i++], c = s[i++];
    if ((b & 0xc0) != 0x80 || (c & 0xc0) != 0x80) return 0;
    if (a == 0xe0 && b < 0xa0) return 0;
    if (a == 0xed && b >= 0xa0) return 0;
    if (a < 0xf0) continue;
    if (i >= n) return 0;
    uint8_t d = s[i++];
    if ((d & 0xc0) != 0x80 || (a == 0xf0 && b < 0x90) ||
        (a == 0xf4 && b >= 0x90)) return 0;
  }
  return 1;
}

int graffiti_message(const uint8_t *suffix, size_t suffix_len,
                     uint8_t *out, size_t out_cap, size_t *out_len) {
  if (!out || !out_len || (!suffix && suffix_len) ||
      suffix_len > GRAFFITI_MAX_SUFFIX ||
      out_cap < GRAFFITI_PREFIX_LEN + suffix_len ||
      !valid_utf8(suffix, suffix_len)) return -1;
  memcpy(out, GRAFFITI_PREFIX, GRAFFITI_PREFIX_LEN);
  if (suffix_len) memcpy(out + GRAFFITI_PREFIX_LEN, suffix, suffix_len);
  *out_len = GRAFFITI_PREFIX_LEN + suffix_len;
  return 0;
}
