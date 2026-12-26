// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ring_test.c
/// @brief Tests of ngx_cp_observer_ring. With the name of a test as argument, only this one runs.
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../ngx_cp_observer_ring.h"

#define SEGMENT 4096u
#define FURTHER 0xFFFDu
#define EMPTY 0xFFFEu
#define POOL_BYTES (1u << 20)

static const char *test_name = "";
static unsigned char pool[POOL_BYTES]; // random bytes, the messages are parts of it
static uint64_t random_state;

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            printf("FAILED %s, line %d: %s\n", test_name, __LINE__, #condition); \
            fflush(stdout); \
            _Exit(1); \
        } \
    } while (0)

/// The ring of a test, with the side of the writer and the side of the reader.
typedef struct {
    unsigned char *base;
    size_t bytes;
    uint32_t segments;
    uint32_t read_pos;
    ObserverRing writer;
} Ring;

static uint32_t
next_random(uint64_t *state)
{
    uint64_t z = (*state += 0x9E3779B97F4A7C15u);

    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9u;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBu;
    return (uint32_t)(z >> 32);
}

/// A random number from low to high.
static uint32_t
random_between(uint32_t low, uint32_t high)
{
    return low + next_random(&random_state) % (high - low + 1);
}

static uint16_t *
field(const Ring *ring, size_t offset)
{
    return (uint16_t *)(void *)(ring->base + offset);
}

static uint16_t *
value(const Ring *ring, uint32_t segment)
{
    return field(ring, 82 + 2 * (size_t)segment);
}

static uint32_t
segments_of(uint32_t length)
{
    return (length + SEGMENT - 1) / SEGMENT;
}

/// "n segments" of a test are n * 4096 bytes, and 65,532 at most.
static uint32_t
bytes_of(uint32_t segments)
{
    return segments * SEGMENT < OBSERVER_MAX_RECORD ? segments * SEGMENT : OBSERVER_MAX_RECORD;
}

/// Makes a new ring, as the reader does it.
static Ring
new_ring(uint32_t segments)
{
    Ring ring = { 0 };
    uint32_t minus_one = 0xFFFFFFFFu;
    uint32_t size;
    uint32_t i;

    ring.segments = segments;
    ring.bytes = 82 + ((size_t)segments + 1) * SEGMENT;
    ring.base = malloc(ring.bytes);
    CHECK(ring.base != NULL && (uintptr_t)ring.base % 8 == 0);
    memset(ring.base, 0, ring.bytes);
    size = (uint32_t)ring.bytes;
    memcpy(ring.base, "observer", 8);
    memcpy(ring.base + 64, &minus_one, 4);
    memcpy(ring.base + 68, &minus_one, 4);
    memcpy(ring.base + 72, &size, 4);
    *field(&ring, 80) = (uint16_t)segments;
    for (i = 0; i < segments; i++) *value(&ring, i) = EMPTY;
    CHECK(observer_ring_init(&ring.writer, ring.base, ring.bytes, (uint16_t)segments) == 0);
    return ring;
}

static void
free_ring(Ring *ring)
{
    free(ring->base);
}

/// Puts both sides of an empty ring to a position.
static void
move_to(Ring *ring, uint32_t position)
{
    ring->read_pos = position;
    ring->writer.write_pos = (uint16_t)position;
    *field(ring, 76) = (uint16_t)position;
    *field(ring, 78) = (uint16_t)position;
}

/// Writes a message of up to 65,532 bytes as one fragment.
static ObserverResult
write_bytes(Ring *ring, const unsigned char *data, uint32_t length)
{
    const char *fragment = (const char *)data;
    uint16_t size = (uint16_t)length;

    CHECK(length <= OBSERVER_MAX_RECORD);
    return observer_ring_write(&ring->writer, &fragment, &size, 1);
}

/// Reads one message, as the reader does it. Returns its length, or 0 if there is none.
static uint32_t
read_message(Ring *ring, unsigned char out[OBSERVER_MAX_RECORD])
{
    uint32_t r = ring->read_pos;
    uint32_t w = __atomic_load_n(field(ring, 76), __ATOMIC_ACQUIRE);
    uint32_t at = r;
    uint32_t length;
    uint32_t n;
    uint32_t i;

    CHECK(w < ring->segments);
    if (w == r) return 0;
    if (*value(ring, r) == FURTHER && w < r) {
        CHECK(w != 0);
        for (i = r; i < ring->segments; i++) CHECK(*value(ring, i) == FURTHER);
        at = 0;
    }
    length = *value(ring, at);
    CHECK(length >= 1 && length <= OBSERVER_MAX_RECORD);
    n = segments_of(length);
    CHECK(n <= (w > at ? w - at : ring->segments - at));
    for (i = 1; i < n; i++) CHECK(*value(ring, at + i) == FURTHER);
    memcpy(out, ring->base + 4178 + (size_t)at * SEGMENT, length);
    if (at != r) {
        for (i = r; i < ring->segments; i++) *value(ring, i) = EMPTY;
    }
    for (i = 0; i < n; i++) *value(ring, at + i) = EMPTY;
    ring->read_pos = (at + n) % ring->segments;
    __atomic_store_n(field(ring, 78), (uint16_t)ring->read_pos, __ATOMIC_RELEASE);
    return length;
}

static void
expect_message(Ring *ring, const unsigned char *data, uint32_t length)
{
    static unsigned char out[OBSERVER_MAX_RECORD];

    CHECK(read_message(ring, out) == length);
    CHECK(memcmp(out, data, length) == 0);
}

static void
expect_state(const Ring *ring, uint32_t write_pos, uint32_t read_pos, const uint16_t *values)
{
    uint32_t i;

    CHECK(*field(ring, 76) == write_pos);
    CHECK(*field(ring, 78) == read_pos);
    CHECK(ring->writer.write_pos == write_pos);
    for (i = 0; i < ring->segments; i++) CHECK(*value(ring, i) == values[i]);
}

/// Checks the result of a write that has to leave every byte of the ring and the position as they are.
#define CHECK_REFUSED(ring, call, result) \
    do { \
        unsigned char *before = malloc((ring)->bytes); \
        uint16_t position = (ring)->writer.write_pos; \
        CHECK(before != NULL); \
        memcpy(before, (ring)->base, (ring)->bytes); \
        CHECK((call) == (result)); \
        CHECK(memcmp(before, (ring)->base, (ring)->bytes) == 0); \
        CHECK((ring)->writer.write_pos == position); \
        free(before); \
    } while (0)

/// Where a message belongs, found segment by segment. Returns the number of segments of the ring if it has no place.
static uint32_t
expected_place(uint32_t segments, uint32_t w, uint32_t r, uint32_t n)
{
    unsigned char used[2048] = { 0 };
    uint32_t free_at_w = 0;
    uint32_t free_at_0 = 0;
    uint32_t i;

    for (i = r; i != w; i = (i + 1) % segments) used[i] = 1;
    while (w + free_at_w < segments && !used[w + free_at_w]) free_at_w++;
    if (n <= free_at_w && (w + n) % segments != r) return w;
    if (w + free_at_w < segments) return segments;
    for (i = w; i < segments; i++) used[i] = 1; // left out
    while (free_at_0 < segments && !used[free_at_0]) free_at_0++;
    return n <= free_at_0 && n != r ? 0 : segments;
}

static void
what_is_written_is_read(void)
{
    static const uint32_t all_segments[] = { 2, 3, 17, 32, 512 };
    static const uint32_t lengths[] = { 1, 4095, 4096, 4097, 65532 };
    size_t i;
    size_t j;
    uint32_t k;

    for (i = 0; i < sizeof(all_segments) / sizeof(all_segments[0]); i++) {
        for (j = 0; j < sizeof(lengths) / sizeof(lengths[0]); j++) {
            Ring ring;

            if (segments_of(lengths[j]) > all_segments[i] / 2) continue;
            ring = new_ring(all_segments[i]);
            for (k = 0; k < 2 * all_segments[i]; k++) {
                CHECK(write_bytes(&ring, pool + k, lengths[j]) == OBSERVER_WRITTEN);
                expect_message(&ring, pool + k, lengths[j]);
            }
            CHECK(memcmp(ring.base, "observer\0", 9) == 0);
            CHECK(*field(&ring, 80) == all_segments[i]);
            free_ring(&ring);
        }
    }
}

static void
fragments_are_joined(void)
{
    static const char *const letters[] = { "ab", "", "c" };
    static const uint16_t letter_sizes[] = { 2, 0, 1 };
    static const char *const with_null[] = { NULL, "abc" };
    static const uint16_t with_null_sizes[] = { 0, 3 };
    static const uint16_t odd_sizes[] = { 1, 4095, 1, 4097, 5000, 8191, 3, 0, 12288, 777 };
    const char *fragments[44];
    uint16_t sizes[44];
    uint32_t length = 0;
    uint32_t i;
    Ring ring = new_ring(32);

    CHECK(observer_ring_write(&ring.writer, letters, letter_sizes, 3) == OBSERVER_WRITTEN);
    expect_message(&ring, (const unsigned char *)"abc", 3);
    CHECK(observer_ring_write(&ring.writer, with_null, with_null_sizes, 2) == OBSERVER_WRITTEN);
    expect_message(&ring, (const unsigned char *)"abc", 3);

    for (i = 0; i < 44; i++) {
        fragments[i] = (const char *)pool + length;
        sizes[i] = (uint16_t)(1 + i * 31);
        length += sizes[i];
    }
    CHECK(observer_ring_write(&ring.writer, fragments, sizes, 44) == OBSERVER_WRITTEN);
    expect_message(&ring, pool, length);

    length = 0;
    for (i = 0; i < sizeof(odd_sizes) / sizeof(odd_sizes[0]); i++) {
        fragments[i] = (const char *)pool + length;
        length += odd_sizes[i];
    }
    CHECK(observer_ring_write(&ring.writer, fragments, odd_sizes, (uint8_t)i) == OBSERVER_WRITTEN);
    expect_message(&ring, pool, length);
    free_ring(&ring);
}

static void
an_empty_message_and_one_of_65533_bytes_are_refused(void)
{
    const char *fragments[255];
    uint16_t sizes[255] = { 0 };
    uint32_t i;
    Ring ring = new_ring(32);

    for (i = 0; i < 255; i++) fragments[i] = (const char *)pool;
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, fragments, sizes, 0), OBSERVER_TOO_LARGE);
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, NULL, NULL, 0), OBSERVER_TOO_LARGE);
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, fragments, sizes, 3), OBSERVER_TOO_LARGE);
    sizes[0] = 65533;
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, fragments, sizes, 1), OBSERVER_TOO_LARGE);
    sizes[0] = 65532;
    sizes[1] = 1;
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, fragments, sizes, 2), OBSERVER_TOO_LARGE);
    for (i = 0; i < 255; i++) sizes[i] = 65535;
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, fragments, sizes, 2), OBSERVER_TOO_LARGE);
    CHECK_REFUSED(&ring, observer_ring_write(&ring.writer, fragments, sizes, 255), OBSERVER_TOO_LARGE);
    CHECK(write_bytes(&ring, pool, 65532) == OBSERVER_WRITTEN);
    expect_message(&ring, pool, 65532);
    free_ring(&ring);
}

static void
a_message_never_wraps(void)
{
    static const uint16_t all_empty[] = { EMPTY, EMPTY, EMPTY, EMPTY };
    static const uint16_t first[] = { 0x1388, FURTHER, EMPTY, EMPTY };
    static const uint16_t second[] = { EMPTY, EMPTY, 0x000A, EMPTY };
    static const uint16_t third[] = { 0x1F40, FURTHER, EMPTY, FURTHER };
    Ring ring = new_ring(4);

    CHECK(write_bytes(&ring, pool, 5000) == OBSERVER_WRITTEN);
    expect_state(&ring, 2, 0, first);
    expect_message(&ring, pool, 5000);
    expect_state(&ring, 2, 2, all_empty);
    CHECK(write_bytes(&ring, pool + 1, 10) == OBSERVER_WRITTEN);
    expect_state(&ring, 3, 2, second);
    expect_message(&ring, pool + 1, 10);
    expect_state(&ring, 3, 3, all_empty);
    CHECK(write_bytes(&ring, pool + 2, 8000) == OBSERVER_WRITTEN);
    expect_state(&ring, 2, 3, third);
    CHECK_REFUSED(&ring, write_bytes(&ring, pool, 1), OBSERVER_FULL);
    expect_state(&ring, 2, 3, third);
    expect_message(&ring, pool + 2, 8000);
    expect_state(&ring, 2, 2, all_empty);
    free_ring(&ring);
}

static void
a_message_can_end_at_the_last_segment(void)
{
    static const uint16_t all_empty[] = { EMPTY, EMPTY, EMPTY, EMPTY };
    static const uint16_t first[] = { 0x1388, FURTHER, EMPTY, EMPTY };
    static const uint16_t at_the_end[] = { EMPTY, EMPTY, 0x1388, FURTHER };
    static const uint16_t full[] = { 0x0001, EMPTY, 0x1388, FURTHER };
    Ring ring = new_ring(4);

    CHECK(write_bytes(&ring, pool, 5000) == OBSERVER_WRITTEN);
    expect_state(&ring, 2, 0, first);
    CHECK_REFUSED(&ring, write_bytes(&ring, pool, 5000), OBSERVER_FULL);
    expect_message(&ring, pool, 5000);
    expect_state(&ring, 2, 2, all_empty);
    CHECK(write_bytes(&ring, pool + 1, 5000) == OBSERVER_WRITTEN);
    expect_state(&ring, 0, 2, at_the_end);
    CHECK(write_bytes(&ring, pool + 2, 1) == OBSERVER_WRITTEN);
    expect_state(&ring, 1, 2, full);
    CHECK_REFUSED(&ring, write_bytes(&ring, pool, 1), OBSERVER_FULL);
    expect_message(&ring, pool + 1, 5000);
    expect_message(&ring, pool + 2, 1);
    expect_state(&ring, 1, 1, all_empty);
    free_ring(&ring);
}

static void
a_full_ring_refuses_and_keeps_everything(void)
{
    uint32_t start;
    uint32_t count;
    uint32_t i;

    for (start = 0; start < 9; start++) {
        Ring ring = new_ring(9);

        move_to(&ring, start);
        for (count = 0; count < 9; count++) {
            if (write_bytes(&ring, pool + count, 5000 + count) != OBSERVER_WRITTEN) break;
        }
        CHECK(count >= 3 && count <= 4);
        CHECK_REFUSED(&ring, write_bytes(&ring, pool, 5000), OBSERVER_FULL);
        CHECK_REFUSED(&ring, write_bytes(&ring, pool, 65532), OBSERVER_FULL);
        for (i = 0; i < count; i++) expect_message(&ring, pool + i, 5000 + i);
        CHECK(ring.read_pos == ring.writer.write_pos);
        free_ring(&ring);
    }
}

static void
one_segment_always_stays_free(void)
{
    uint32_t segments;
    uint32_t i;

    for (segments = 2; segments <= 9; segments++) {
        Ring ring = new_ring(segments);

        for (i = 0; i < segments - 1; i++) CHECK(write_bytes(&ring, pool + i, 1) == OBSERVER_WRITTEN);
        CHECK_REFUSED(&ring, write_bytes(&ring, pool, 1), OBSERVER_FULL);
        for (i = 0; i < segments - 1; i++) expect_message(&ring, pool + i, 1);
        free_ring(&ring);
    }
}

static void
a_body_of_1_mib_in_pieces_of_16_kib_fits(void)
{
    uint32_t i;
    Ring ring = new_ring(OBSERVER_SEGMENTS);

    CHECK(ring.bytes == OBSERVER_BYTES);
    for (i = 0; i < 64; i++) CHECK(write_bytes(&ring, pool + i * 16000, 16392) == OBSERVER_WRITTEN);
    CHECK(*field(&ring, 76) == 320);
    for (i = 0; i < 64; i++) expect_message(&ring, pool + i * 16000, 16392);
    free_ring(&ring);
}

static void
random_traffic_arrives_in_order(void)
{
    enum { MESSAGES = 100000, RINGS = 39 };
    static struct { uint32_t offset, length; } list[MESSAGES / RINGS + 1];
    uint32_t total = 0;
    uint32_t refused = 0;
    uint32_t segments;

    for (segments = 2; segments <= 40; segments++) {
        uint32_t wanted = MESSAGES / RINGS + (segments - 2 < MESSAGES % RINGS);
        uint32_t written = 0;
        uint32_t read = 0;
        Ring ring = new_ring(segments);

        while (read < wanted) {
            if (written < wanted && random_between(0, 99) < 55) {
                uint32_t n = random_between(1, segments / 2 < 16 ? segments / 2 : 16);
                uint32_t length = random_between((n - 1) * SEGMENT + 1, bytes_of(n));
                uint32_t offset = random_between(0, POOL_BYTES - OBSERVER_MAX_RECORD);
                uint32_t first = random_between(0, length);
                uint32_t second = random_between(0, length - first);
                const char *data = (const char *)pool + offset;
                const char *fragments[] = { data, data + first, data + first + second };
                uint16_t sizes[] = { (uint16_t)first, (uint16_t)second, (uint16_t)(length - first - second) };
                uint32_t at = expected_place(segments, ring.writer.write_pos, ring.read_pos, n);
                ObserverResult result = observer_ring_write(&ring.writer, fragments, sizes, 3);

                CHECK(result == (at < segments ? OBSERVER_WRITTEN : OBSERVER_FULL));
                if (result == OBSERVER_FULL) {
                    refused++;
                    continue;
                }
                CHECK(*value(&ring, at) == length);
                CHECK(ring.writer.write_pos == (at + n) % segments);
                list[written].offset = offset;
                list[written].length = length;
                written++;
            } else if (read < written) {
                expect_message(&ring, pool + list[read].offset, list[read].length);
                read++;
            } else {
                static unsigned char out[OBSERVER_MAX_RECORD];

                CHECK(read_message(&ring, out) == 0);
            }
        }
        total += read;
        free_ring(&ring);
    }
    CHECK(total == MESSAGES);
    CHECK(refused > 0);
}

static void
an_empty_ring_takes_every_message_from_32_segments_on(void)
{
    static const uint32_t all_segments[] = { 32, 33, 512 };
    size_t i;
    uint32_t position;
    uint32_t n;

    for (i = 0; i < sizeof(all_segments) / sizeof(all_segments[0]); i++) {
        Ring ring = new_ring(all_segments[i]);

        for (position = 0; position < all_segments[i]; position++) {
            for (n = 1; n <= 16; n++) {
                move_to(&ring, position);
                CHECK(write_bytes(&ring, pool + position, bytes_of(n)) == OBSERVER_WRITTEN);
                expect_message(&ring, pool + position, bytes_of(n));
            }
        }
        free_ring(&ring);
    }
}

static void
a_small_empty_ring_can_refuse(void)
{
    Ring ring = new_ring(3);

    move_to(&ring, 2);
    CHECK_REFUSED(&ring, write_bytes(&ring, pool, 5000), OBSERVER_FULL);
    CHECK_REFUSED(&ring, write_bytes(&ring, pool, 5000), OBSERVER_FULL);
    CHECK(write_bytes(&ring, pool, 4096) == OBSERVER_WRITTEN);
    expect_message(&ring, pool, 4096);
    free_ring(&ring);
}

static void
read_pos_outside_is_broken(void)
{
    static const uint32_t all_segments[] = { 2, 32, 512, 2048 };
    size_t i;
    size_t j;

    for (i = 0; i < sizeof(all_segments) / sizeof(all_segments[0]); i++) {
        uint32_t outside[] = { all_segments[i], all_segments[i] + 1, 65535 };
        Ring ring = new_ring(all_segments[i]);

        for (j = 0; j < 3; j++) {
            *field(&ring, 78) = (uint16_t)outside[j];
            CHECK_REFUSED(&ring, write_bytes(&ring, pool, 100), OBSERVER_BROKEN);
        }
        *field(&ring, 78) = 0;
        CHECK(write_bytes(&ring, pool, 100) == OBSERVER_WRITTEN);
        expect_message(&ring, pool, 100);
        free_ring(&ring);
    }
}

static void
write_pos_is_never_read_back(void)
{
    static const uint32_t all_segments[] = { 2, 5, 32, 40 };
    uint32_t written = 0;
    size_t i;
    uint32_t k;
    uint32_t j;

    for (i = 0; i < sizeof(all_segments) / sizeof(all_segments[0]); i++) {
        uint32_t segments = all_segments[i];
        uint32_t w = 0;
        Ring ring = new_ring(segments);
        Ring expected = new_ring(segments); // the bytes that the ring has after a message

        for (k = 0; k < 2000; k++) {
            uint32_t length = random_between(1, bytes_of(segments < 16 ? segments : 16));
            uint32_t n = segments_of(length);
            uint32_t offset = random_between(0, POOL_BYTES - OBSERVER_MAX_RECORD);
            uint32_t r = random_between(0, segments - 1);
            uint32_t size = random_between(0, 0xFFFFFFFEu);
            uint32_t at = expected_place(segments, w, r, n);

            *field(&ring, 76) = (uint16_t)random_between(0, 65535);
            *field(&ring, 78) = (uint16_t)r;
            *field(&ring, 80) = (uint16_t)random_between(0, 65535);
            memcpy(ring.base + 72, &size, 4);
            for (j = 0; j < segments; j++) *value(&ring, j) = (uint16_t)random_between(0, 65535);
            if (at == segments) {
                CHECK_REFUSED(&ring, write_bytes(&ring, pool + offset, length), OBSERVER_FULL);
                continue;
            }
            memcpy(expected.base, ring.base, ring.bytes);
            *value(&expected, at) = (uint16_t)length;
            for (j = 1; j < n; j++) *value(&expected, at + j) = FURTHER;
            if (at != w) {
                for (j = w; j < segments; j++) *value(&expected, j) = FURTHER;
            }
            memcpy(expected.base + 4178 + (size_t)at * SEGMENT, pool + offset, length);
            w = (at + n) % segments;
            *field(&expected, 76) = (uint16_t)w;
            CHECK(write_bytes(&ring, pool + offset, length) == OBSERVER_WRITTEN);
            CHECK(memcmp(ring.base, expected.base, ring.bytes) == 0);
            written++;
        }
        free_ring(&expected);
        free_ring(&ring);
    }
    CHECK(written > 0);
}

static void
a_ring_that_does_not_fit_is_refused(void)
{
    size_t bytes = 82 + (size_t)2049 * SEGMENT;
    unsigned char *base = calloc(1, bytes + 8);
    ObserverRing ring;
    size_t i;

    CHECK(base != NULL);
    CHECK(observer_ring_init(&ring, NULL, bytes, 2) == -1);
    for (i = 1; i < 8; i++) CHECK(observer_ring_init(&ring, base + i, bytes, 2) == -1);
    CHECK(observer_ring_init(&ring, base, 82 + 3 * SEGMENT - 1, 2) == -1);
    CHECK(observer_ring_init(&ring, base, bytes - 1, 2048) == -1);
    CHECK(observer_ring_init(&ring, base, 0, 2) == -1);
    CHECK(observer_ring_init(&ring, base, bytes, 0) == -1);
    CHECK(observer_ring_init(&ring, base, bytes, 1) == -1);
    CHECK(observer_ring_init(&ring, base, bytes + 8, 2049) == -1);
    CHECK(observer_ring_init(&ring, base, SIZE_MAX, 2049) == -1);
    CHECK(observer_ring_init(&ring, base, SIZE_MAX, 65535) == -1);
    CHECK(observer_ring_init(&ring, base, 82 + 3 * SEGMENT, 2) == 0);
    CHECK(observer_ring_init(&ring, base, bytes, 2048) == 0);
    CHECK(ring.base == base && ring.segments == 2048 && ring.write_pos == 0);
    for (i = 0; i < bytes; i++) CHECK(base[i] == 0);
    free(base);
}

static const unsigned char ready_answer[16] = {
    0x4F, 0x41, 0x53, 0x52, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x52, 0x10, 0x20, 0x00
};

static void
the_bytes_of_hello_and_of_the_records_are_fixed(void)
{
    static const unsigned char hello[24] = {
        0x4F, 0x41, 0x53, 0x4F, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x02,
        0x02, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00
    };
    static const unsigned char refused_answer[16] = { 0x4F, 0x41, 0x53, 0x52, 0x01, 0x00, 0x02, 0x00 };
    static const unsigned char answer[21] = {
        0x01, 0x80, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x9C, 0x01, 0x00, 0x00,
        0x00, 0x10, 0xA5, 0xD4, 0xE8, 0x00, 0x00, 0x00, 0x00
    };
    static const unsigned char answer_with_id[57] = {
        0x01, 0x80, 0x03, 0x00, 0x00, 0x00, 0x02, 0x00, 0x2C, 0x03, 0x00, 0x00,
        0x20, 0xB1, 0xAC, 0xD4, 0xE8, 0x00, 0x00, 0x00, 0x24,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x2D, 0x30, 0x30, 0x30, 0x30, 0x2D, 0x34, 0x30, 0x30, 0x30,
        0x2D, 0x38, 0x30, 0x30, 0x30, 0x2D, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31
    };
    static const unsigned char done[11] = {
        0x02, 0x80, 0x03, 0x00, 0x00, 0x00, 0x05, 0x02, 0x00, 0x93, 0x01
    };
    static const unsigned char counters[54] = {
        0x03, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x0A, 0, 0, 0, 0, 0, 0, 0, 0x07, 0, 0, 0, 0, 0, 0, 0, 0x00, 0, 0, 0, 0, 0, 0, 0,
        0x01, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x2C, 0x01, 0, 0, 0, 0, 0, 0
    };
    static const ObserverCounters values = {
        .sessions = 10, .written = 7, .unobserved = 0, .dropped = 1, .unsent = 1, .transparent = 300
    };
    // Other bytes at every place, so that an exchanged or missing one shows
    static const unsigned char wide_hello[24] = {
        0x4F, 0x41, 0x53, 0x4F, 0x01, 0x00, 0x02, 0x01, 0x04, 0x03, 0x00, 0x02,
        0x14, 0x13, 0x12, 0x11, 0x24, 0x23, 0x22, 0x21, 0x34, 0x33, 0x32, 0x31
    };
    static const unsigned char wide_answer[21] = {
        0x01, 0x80, 0x14, 0x13, 0x12, 0x11, 0x02, 0x01, 0x24, 0x23, 0x22, 0x21,
        0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41, 0x00
    };
    static const unsigned char wide_done[11] = {
        0x02, 0x80, 0x14, 0x13, 0x12, 0x11, 0x55, 0x02, 0x01, 0x04, 0x03
    };
    unsigned char out[85];

    memset(out, 0xAA, sizeof(out));
    observer_hello(out, 1, 4, 2, 101, 101);
    CHECK(memcmp(out, hello, 24) == 0 && out[24] == 0xAA);
    observer_hello(out, 0x0102, 0x0304, 0x11121314, 0x21222324, 0x31323334);
    CHECK(memcmp(out, wide_hello, 24) == 0 && out[24] == 0xAA);

    CHECK(observer_check_answer(ready_answer) == 0);
    CHECK(observer_check_answer(refused_answer) == 2);

    memset(out, 0xAA, sizeof(out));
    CHECK(observer_answer_record(out, 3, 0, 412, 1000000000000u, NULL, 0) == 21);
    CHECK(memcmp(out, answer, 21) == 0 && out[21] == 0xAA);
    CHECK(observer_answer_record(out, 0x11121314, 0x0102, 0x21222324, 0x4142434445464748u, "", 0) == 21);
    CHECK(memcmp(out, wide_answer, 21) == 0 && out[21] == 0xAA);
    CHECK(
        observer_answer_record(out, 3, 2, 812, 1000000500000u, "00000000-0000-4000-8000-000000000001", 36) == 57
    );
    CHECK(memcmp(out, answer_with_id, 57) == 0 && out[57] == 0xAA);

    memset(out, 0xAA, sizeof(out));
    CHECK(observer_done_record(out, 3, 5, 2, 403) == 11);
    CHECK(memcmp(out, done, 11) == 0 && out[11] == 0xAA);
    CHECK(observer_done_record(out, 0x11121314, 0x55, 0x0102, 0x0304) == 11);
    CHECK(memcmp(out, wide_done, 11) == 0 && out[11] == 0xAA);

    memset(out, 0xAA, sizeof(out));
    CHECK(observer_counters_record(out, &values) == 54);
    CHECK(memcmp(out, counters, 54) == 0 && out[54] == 0xAA);
}

static void
an_id_has_at_most_64_bytes(void)
{
    static const size_t lengths[] = { 0, 36, 63, 64, 65 };
    static const size_t expected[] = { 21, 57, 84, 85, 85 };
    unsigned char out[96];
    size_t i;
    size_t j;

    for (i = 0; i < 5; i++) {
        memset(out, 0xAA, sizeof(out));
        // The id lies in memory of its own size, so that a sanitizer sees an access behind it
        char *id = malloc(lengths[i] + 1);

        CHECK(id != NULL);
        memset(id, 'a', lengths[i]);
        id = realloc(id, lengths[i] > 0 ? lengths[i] : 1);
        CHECK(id != NULL);
        CHECK(observer_answer_record(out, 3, 2, 812, 1, id, lengths[i]) == expected[i]);
        CHECK(out[20] == expected[i] - 21);
        for (j = 21; j < expected[i]; j++) CHECK(out[j] == 'a');
        for (j = expected[i]; j < sizeof(out); j++) CHECK(out[j] == 0xAA);
        free(id);
    }
}

static void
an_answer_with_another_value_is_refused(void)
{
    unsigned char in[16];
    uint32_t i;
    uint32_t other;

    memcpy(in, ready_answer, 16);
    CHECK(observer_check_answer(in) == 0);
    for (i = 1; i <= 3; i++) {
        in[6] = (unsigned char)i;
        CHECK(observer_check_answer(in) == (int)i);
    }
    for (i = 0; i < 16; i++) {
        for (other = 0; other < 256; other++) {
            int is_status = i == 6 && other >= 1 && other <= 3;

            if (other == ready_answer[i]) continue;
            memcpy(in, ready_answer, 16);
            in[i] = (unsigned char)other;
            CHECK(observer_check_answer(in) == (is_status ? (int)other : -1));
        }
    }
}

enum { THREAD_MESSAGES = 100000 };

/// The message with this number: 4 bytes number, 4 bytes length, then a part of the pool, all cut after its length.
static uint32_t
numbered_message(uint32_t number, unsigned char head[8], const unsigned char **rest)
{
    uint64_t state = number;
    uint32_t length = 1 + next_random(&state) % OBSERVER_MAX_RECORD;

    if (number % 4 == 0) length = 1 + length % 64; // short ones too
    memcpy(head, &number, 4);
    memcpy(head + 4, &length, 4);
    *rest = pool + next_random(&state) % (POOL_BYTES - OBSERVER_MAX_RECORD);
    return length;
}

static void *
writer_thread(void *argument)
{
    Ring *ring = argument;
    uint32_t number;

    for (number = 0; number < THREAD_MESSAGES; number++) {
        unsigned char head[8];
        const unsigned char *rest;
        uint32_t length = numbered_message(number, head, &rest);
        uint32_t head_size = length < 8 ? length : 8;
        const char *fragments[] = { (const char *)head, (const char *)rest };
        uint16_t sizes[] = { (uint16_t)head_size, (uint16_t)(length - head_size) };
        ObserverResult result;

        while ((result = observer_ring_write(&ring->writer, fragments, sizes, 2)) == OBSERVER_FULL) sched_yield();
        CHECK(result == OBSERVER_WRITTEN);
    }
    return NULL;
}

static void *
reader_thread(void *argument)
{
    static unsigned char out[OBSERVER_MAX_RECORD];
    Ring *ring = argument;
    uint32_t number;

    for (number = 0; number < THREAD_MESSAGES; number++) {
        unsigned char head[8];
        const unsigned char *rest;
        uint32_t expected = numbered_message(number, head, &rest);
        uint32_t head_size = expected < 8 ? expected : 8;
        uint32_t length;

        while ((length = read_message(ring, out)) == 0) sched_yield();
        CHECK(length == expected);
        CHECK(memcmp(out, head, head_size) == 0);
        CHECK(memcmp(out + head_size, rest, length - head_size) == 0);
    }
    CHECK(read_message(ring, out) == 0);
    return NULL;
}

static void
two_threads(void)
{
    pthread_t writer;
    pthread_t reader;
    Ring ring = new_ring(32);

    CHECK(pthread_create(&reader, NULL, reader_thread, &ring) == 0);
    CHECK(pthread_create(&writer, NULL, writer_thread, &ring) == 0);
    CHECK(pthread_join(writer, NULL) == 0);
    CHECK(pthread_join(reader, NULL) == 0);
    free_ring(&ring);
}

#define TEST(name) { #name, name }

static const struct { const char *name; void (*run)(void); } tests[] = {
    TEST(what_is_written_is_read),
    TEST(fragments_are_joined),
    TEST(an_empty_message_and_one_of_65533_bytes_are_refused),
    TEST(a_message_never_wraps),
    TEST(a_message_can_end_at_the_last_segment),
    TEST(a_full_ring_refuses_and_keeps_everything),
    TEST(one_segment_always_stays_free),
    TEST(a_body_of_1_mib_in_pieces_of_16_kib_fits),
    TEST(random_traffic_arrives_in_order),
    TEST(an_empty_ring_takes_every_message_from_32_segments_on),
    TEST(a_small_empty_ring_can_refuse),
    TEST(read_pos_outside_is_broken),
    TEST(write_pos_is_never_read_back),
    TEST(a_ring_that_does_not_fit_is_refused),
    TEST(the_bytes_of_hello_and_of_the_records_are_fixed),
    TEST(an_id_has_at_most_64_bytes),
    TEST(an_answer_with_another_value_is_refused),
    TEST(two_threads),
};

int
main(int argc, char **argv)
{
    size_t passed = 0;
    size_t i;

    random_state = 1;
    for (i = 0; i < POOL_BYTES; i++) pool[i] = (unsigned char)next_random(&random_state);
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        struct timespec start;
        struct timespec end;

        test_name = tests[i].name;
        if (argc > 1 && strcmp(argv[1], test_name) != 0) continue;
        random_state = 1;
        clock_gettime(CLOCK_MONOTONIC, &start);
        tests[i].run();
        clock_gettime(CLOCK_MONOTONIC, &end);
        printf(
            "passed %s (%.2f s)\n",
            test_name,
            (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9
        );
        fflush(stdout);
        passed++;
    }
    if (passed == 0) {
        printf("FAILED: there is no test with this name\n");
        return 1;
    }
    return 0;
}
