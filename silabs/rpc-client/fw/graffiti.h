#ifndef SILABS_GRAFFITI_H
#define SILABS_GRAFFITI_H
#include <stddef.h>
#include <stdint.h>

#define GRAFFITI_PREFIX "No-OEM Graffiti: "
#define GRAFFITI_PREFIX_LEN 17u
#define GRAFFITI_MAX_SUFFIX 512u

/* Construct only the approved raw message from a valid UTF-8 suffix.
 * Returns 0 on success, -1 on malformed input or insufficient output space.
 * No arbitrary raw-message or digest signing entry point is provided here. */
int graffiti_message(const uint8_t *suffix, size_t suffix_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);
#endif
