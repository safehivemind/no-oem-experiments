#define _GNU_SOURCE
#include "mee.h"
#include "crypto.h"

#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__aarch64__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

enum { MEE, PLAIN, COPY, CTR, CMAC };
static const char *const implementations[] = {
    "mee", "plain", "memcpy", "ctr_only", "cmac_only"
};
static const uint8_t enc_key[16] = {1}, mac_key[16] = {2};
static volatile uint64_t checksum;
static void *(*volatile copy_bytes)(void *, const void *, size_t) = memcpy;

static void fail(const char *message)
{
    fprintf(stderr, "bench2: %s\n", message);
    exit(EXIT_FAILURE);
}

static uint64_t number(const char *value, uint64_t min, uint64_t max)
{
    char *end;
    errno = 0;
    uintmax_t n = strtoumax(value, &end, 10);
    if (*value < '0' || *value > '9' || *end || errno || n < min || n > max)
        fail("numeric argument out of range");
    return n;
}

static uint64_t now_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + t.tv_nsec;
}

static void self_check(mee_t *m, size_t idx)
{
    uint8_t input[4096], output[4096], old[4096], fresh[4096];
    uint8_t old_tag[16], fresh_tag[16];
    size_t block = m->BS;
    uint8_t *ct = m->dram + m->off_data + idx * block;
    uint8_t *tag = m->dram + m->off_dmac + idx * sizeof(old_tag);

    memset(input, 0x11, block);
    if (mee_write(m, idx, input) || mee_read(m, idx, output) ||
        memcmp(input, output, block))
        fail("self-check: write/read round-trip failed");
    ct[0] ^= 1;
    if (mee_read(m, idx, output) != -1)
        fail("self-check: ciphertext tampering accepted");
    ct[0] ^= 1;

    memcpy(old, ct, block);
    memcpy(old_tag, tag, sizeof(old_tag));
    memset(input, 0x22, block);
    if (mee_write(m, idx, input) || mee_read(m, idx, output) ||
        memcmp(input, output, block))
        fail("self-check: fresh write/read failed");
    memcpy(fresh, ct, block);
    memcpy(fresh_tag, tag, sizeof(fresh_tag));
    memcpy(ct, old, block);
    memcpy(tag, old_tag, sizeof(old_tag));
    if (mee_read(m, idx, output) != -1)
        fail("self-check: replay accepted");
    memcpy(ct, fresh, block);
    memcpy(tag, fresh_tag, sizeof(fresh_tag));
}

struct bench {
    mee_t *tree;
    uint8_t *region, *other;
    size_t blocks, block;
    int write;
};

static uint64_t measure(const struct bench *b, int impl, int random, uint64_t iters)
{
    uint8_t input[4096], output[4096], tag[16], iv[16] = {0};
    memset(input, 0x33, b->block);
    const mee_t *keys = b->tree;
    uint64_t rng = UINT64_C(0x1234567), sum = 0;
    size_t idx = 0;
    uint64_t start = now_ns();
    for (uint64_t i = 0; i < iters; i++) {
        if (random) {
            rng = rng * UINT64_C(6364136223846793005) + 1;
            idx = (rng >> 32) % b->blocks;
        }
        uint8_t *p = b->region + idx * b->block;
        uint8_t *q = b->other + idx * b->block;
        const uint8_t *result;
        switch (impl) {
        case MEE:
            if (b->write ? mee_write(b->tree, idx, input)
                         : mee_read(b->tree, idx, output))
                fail("timed MEE access failed");
            result = b->write ? input : output;
            break;
        case PLAIN:
            result = b->write ? copy_bytes(p, input, b->block)
                              : copy_bytes(output, p, b->block);
            break;
        case COPY:
            result = b->write ? copy_bytes(p, q, b->block)
                              : copy_bytes(q, p, b->block);
            break;
        case CTR:
            memcpy(iv, &idx, sizeof(idx));
            aes128_ctr_rk(keys->rk_enc, iv, b->write ? input : p,
                         b->write ? p : output, b->block);
            result = b->write ? p : output;
            break;
        default:
            aes128_cmac_rk(keys->rk_mac, keys->mk1, keys->mk2,
                          b->write ? q : p, b->block, tag);
            result = tag;
            break;
        }
        sum += result[0];
        if (!random && ++idx == b->blocks)
            idx = 0;
    }
    uint64_t elapsed = now_ns() - start;
    checksum += sum;
    return elapsed;
}

int main(int argc, char **argv)
{
    static const char *const flags[] = {
        "--region-bytes", "--block", "--arity", "--height",
        "--mode", "--op", "--reps", "--iters", "--cpu"
    };
    enum { REGION, BLOCK, ARITY, HEIGHT, MODE, OP, REPS, ITERS, CPU, FLAGS };
    const char *values[FLAGS] = {0};
    if (argc != 1 + 2 * FLAGS)
        fail("usage: bench2 --region-bytes N --block B --arity 8 --height auto|H "
             "--mode ce|sw --op read|write --reps R --iters I --cpu C");
    for (int i = 1; i < argc; i += 2) {
        size_t j = 0;
        while (j < FLAGS && strcmp(argv[i], flags[j]))
            j++;
        if (j == FLAGS || values[j])
            fail("unknown or duplicate flag");
        values[j] = argv[i + 1];
    }

    size_t region = number(values[REGION], 1, SIZE_MAX);
    size_t block = number(values[BLOCK], 1, 4096);
    int arity = number(values[ARITY], 0, INT32_MAX);
    int height = strcmp(values[HEIGHT], "auto") ?
        number(values[HEIGHT], 1, INT32_MAX) : 0;
    uint64_t reps = number(values[REPS], 1, UINT64_MAX - 1);
    uint64_t iters = number(values[ITERS], 1, UINT64_MAX - 1);
    int cpu = number(values[CPU], 0, CPU_SETSIZE - 1);
    int write = !strcmp(values[OP], "write");
    int ce = !strcmp(values[MODE], "ce");
    if ((!write && strcmp(values[OP], "read")) || (!ce && strcmp(values[MODE], "sw")))
        fail("expected --op read|write and --mode ce|sw");
    if (block % 8)
        fail("block size must be a multiple of 8 for counter alignment");
    if (region % block)
        fail("region size must be a multiple of block size");

    if (arity != 8 || arity > MEE_MAX_ARITY)
        fail("benchmark requires arity 8");

    size_t blocks = region / block;
    int minimum_height = 1;
    uint64_t capacity = arity;
    while (capacity < blocks && minimum_height < MEE_MAX_HEIGHT) {
        capacity *= arity;
        minimum_height++;
    }
    if (capacity < blocks || height > MEE_MAX_HEIGHT) {
        fprintf(stderr, "bench2: rejected region=%zu block=%zu arity=%d height=%s "
                        "(requires more capacity or height than supported at maximum height %d)\n",
                region, block, arity, values[HEIGHT], MEE_MAX_HEIGHT);
        return 2;
    }
    if (!height)
        height = minimum_height;
    if (height < minimum_height) {
        fprintf(stderr, "bench2: rejected region=%zu block=%zu arity=%d height=%d "
                        "(minimum height %d)\n",
                region, block, arity, height, minimum_height);
        return 2;
    }
    for (int h = minimum_height; h < height; h++)
        capacity *= arity;
    uint64_t payload = capacity * block;
    if (payload >= UINT64_C(512) * 1024 * 1024) {
        fprintf(stderr, "bench2: rejected region=%zu block=%zu arity=%d height=%d "
                        "tree_payload_bytes=%" PRIu64 " (limit 512 MiB)\n",
                region, block, arity, height, payload);
        return 2;
    }
    fprintf(stderr, "region=%zu block=%zu arity=%d height=%d active_blocks=%zu "
                    "tree_blocks=%" PRIu64 " tree_payload_bytes=%" PRIu64 "\n",
            region, block, arity, height, blocks, capacity, payload);

    cpu_set_t affinity;
    CPU_ZERO(&affinity);
    CPU_SET(cpu, &affinity);
    if (sched_setaffinity(0, sizeof(affinity), &affinity)) {
        fprintf(stderr, "bench2: CPU %d: ", cpu);
        perror("sched_setaffinity");
        return EXIT_FAILURE;
    }

    if (ce) {
#if defined(__aarch64__)
        if (!(getauxval(AT_HWCAP) & HWCAP_AES))
            fail("CE mode unavailable: ARM AES capability missing");
#else
        fail("CE mode unavailable: crypto.c requires AArch64");
#endif
    }
    g_aes_use_ce = ce;

    mee_t tree = {0};
    if (mee_init(&tree, arity, height, block, enc_key, mac_key)) {
        mee_free(&tree);
        fail("mee_init failed");
    }
    fprintf(stderr, "tree_dram_bytes=%zu baseline_buffer_bytes=%zu\n",
            tree.dram_len, 2 * region);
    struct bench b = {
        .tree = &tree,
        .region = malloc(region), .other = malloc(region),
        .blocks = blocks, .block = block, .write = write
    };
    if (!b.region || !b.other)
        fail("buffer allocation failed");
    self_check(&tree, 0);
    if (blocks > 1)
        self_check(&tree, blocks - 1);

    memset(b.region, 0x55, region);
    memset(b.other, 0xAA, region);
    for (int random = 0; random <= 1; random++) {
        for (int impl = MEE; impl <= CMAC; impl++) {
            measure(&b, impl, random, iters);
            for (uint64_t rep = 1; rep <= reps; rep++) {
                uint64_t elapsed = measure(&b, impl, random, iters);
                if (!elapsed)
                    fail("zero elapsed time; increase --iters");
                double ns = (double)elapsed / iters;
                if (printf("%s,%s,%s,%zu,%zu,%d,%d,%s,%d,%" PRIu64 ",%" PRIu64 ",%.9g,%.9g\n",
                           implementations[impl], values[OP], random ? "random" : "sequential",
                           region, block, arity, height, values[MODE], cpu, rep, iters,
                           ns, 1000.0 * block / ns) < 0)
                    fail("CSV write failed");
            }
        }
    }
    if (fflush(stdout) == EOF)
        fail("CSV flush failed");
    mee_free(&tree);
    free(b.region);
    free(b.other);
    return EXIT_SUCCESS;
}
