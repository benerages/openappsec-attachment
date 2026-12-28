// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ring_test.c
/// @brief Tests of ngx_cp_decider_ring. With the name of a test as argument, only this one runs.
///
/// The writer of the ring is ngx_cp_observer_ring. Rings, messages and buffers lie in memory of exactly their size, so
/// that a sanitizer sees an access outside of them.
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../ngx_cp_decider_ring.h"
#include "../../ngx_cp_observer_ring.h"

#define SEGMENT 4096u
#define FURTHER 0xFFFDu
#define EMPTY 0xFFFEu
#define HEAD_BYTES 64u // a verdict without texts
#define COUNT(list) (sizeof(list) / sizeof((list)[0]))

static const char *test_name = "";
static unsigned char pool[1u << 17]; // random bytes, the messages are parts of it
static uint64_t random_state;

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            printf("FAILED %s, line %d: %s\n", test_name, __LINE__, #condition); \
            fflush(stdout); \
            _Exit(1); \
        } \
    } while (0)

typedef struct {
    unsigned char *base;
    size_t bytes;
    uint32_t segments;
    ObserverRing writer;
    DeciderRing reader;
} Ring;

static uint32_t
next_random(void)
{
    uint64_t z = (random_state += 0x9E3779B97F4A7C15u);

    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9u;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBu;
    return (uint32_t)(z >> 32);
}

/// A random number from low to high.
static uint32_t
random_between(uint32_t low, uint32_t high)
{
    return low + next_random() % (high - low + 1);
}

static void *
allocate(size_t bytes)
{
    void *memory = malloc(bytes);

    CHECK(memory != NULL);
    return memory;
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

/// Makes a new ring. All that the reader does not have to look at has other bytes than the format says.
static Ring
new_ring(uint32_t segments)
{
    Ring ring = { 0 };
    uint32_t i;

    ring.segments = segments;
    ring.bytes = 82 + ((size_t)segments + 1) * SEGMENT;
    ring.base = allocate(ring.bytes);
    CHECK((uintptr_t)ring.base % 8 == 0);
    memset(ring.base, 0xAA, ring.bytes);
    *field(&ring, 76) = 0;
    *field(&ring, 78) = 0;
    for (i = 0; i < segments; i++) *value(&ring, i) = EMPTY;
    CHECK(observer_ring_init(&ring.writer, ring.base, ring.bytes, (uint16_t)segments) == 0);
    CHECK(decider_ring_init(&ring.reader, ring.base, ring.bytes, (uint16_t)segments) == 0);
    return ring;
}

/// Puts both sides of an empty ring to a position.
static void
move_to(Ring *ring, uint32_t position)
{
    ring->writer.write_pos = (uint16_t)position;
    ring->reader.read_pos = (uint16_t)position;
    *field(ring, 76) = (uint16_t)position;
    *field(ring, 78) = (uint16_t)position;
}

static ObserverResult
write_bytes(Ring *ring, const unsigned char *data, uint32_t length)
{
    const char *fragment = (const char *)data;
    uint16_t size = (uint16_t)length;

    return observer_ring_write(&ring->writer, &fragment, &size, 1);
}

/// Reads a message into memory of its size.
static void
expect_message(Ring *ring, const unsigned char *data, uint32_t length)
{
    unsigned char *out = allocate(length);
    size_t got = 0;

    CHECK(decider_ring_read(&ring->reader, out, length, &got) == 1);
    CHECK(got == length);
    CHECK(memcmp(out, data, length) == 0);
    free(out);
}

static void
expect_state(const Ring *ring, uint32_t read_pos, const uint16_t *values)
{
    uint32_t i;

    CHECK(*field(ring, 78) == read_pos);
    CHECK(ring->reader.read_pos == read_pos);
    for (i = 0; i < ring->segments; i++) CHECK(*value(ring, i) == values[i]);
}

/// Reads with a result other than 1, which leaves the ring, the position, the length and the buffer as they are.
static void
expect_nothing(Ring *ring, size_t size, int result)
{
    unsigned char *before = allocate(ring->bytes);
    unsigned char *out = allocate(size);
    uint16_t position = ring->reader.read_pos;
    size_t length = 12345;
    size_t i;

    memcpy(before, ring->base, ring->bytes);
    memset(out, 0x55, size);
    CHECK(decider_ring_read(&ring->reader, out, size, &length) == result);
    CHECK(memcmp(before, ring->base, ring->bytes) == 0);
    CHECK(ring->reader.read_pos == position);
    CHECK(length == 12345);
    for (i = 0; i < size; i++) CHECK(out[i] == 0x55);
    free(out);
    free(before);
}

static void
what_is_written_is_read_at_every_position(void)
{
    static const uint32_t all_segments[] = { 2, 3, 32, DECIDER_SEGMENTS };
    static const uint32_t lengths[] = { 1, DECIDER_MAX_VERDICT, 4095, 4096, 4097, 8192, 65532 };
    size_t i;
    size_t j;
    uint32_t k;
    uint32_t s;

    for (i = 0; i < COUNT(all_segments); i++) {
        for (j = 0; j < COUNT(lengths); j++) {
            uint32_t n = (lengths[j] + SEGMENT - 1) / SEGMENT;
            Ring ring;

            if (n > all_segments[i] / 2) continue;
            ring = new_ring(all_segments[i]);
            for (k = 0; k < all_segments[i]; k++) {
                move_to(&ring, k);
                expect_nothing(&ring, 1, 0);
                CHECK(write_bytes(&ring, pool + k, lengths[j]) == OBSERVER_WRITTEN);
                expect_message(&ring, pool + k, lengths[j]);
                CHECK(ring.reader.read_pos == ring.writer.write_pos);
                CHECK(*field(&ring, 78) == ring.writer.write_pos);
                for (s = 0; s < all_segments[i]; s++) CHECK(*value(&ring, s) == EMPTY);
                expect_nothing(&ring, 1, 0);
            }
            free(ring.base);
        }
    }
}

static void
a_message_after_the_end_of_the_ring_is_read(void)
{
    static const uint16_t all_empty[] = { EMPTY, EMPTY, EMPTY, EMPTY };
    static const uint16_t left_out[] = { 0x1F40, FURTHER, EMPTY, FURTHER };
    static const uint16_t second_only[] = { 0x0001, EMPTY, EMPTY, EMPTY };
    Ring ring = new_ring(4);

    // Segment 3 is left out
    move_to(&ring, 3);
    CHECK(write_bytes(&ring, pool, 8000) == OBSERVER_WRITTEN);
    expect_state(&ring, 3, left_out);
    expect_message(&ring, pool, 8000);
    expect_state(&ring, 2, all_empty);

    // A message ends with the last segment, and the next one begins at 0
    CHECK(write_bytes(&ring, pool + 1, 5000) == OBSERVER_WRITTEN);
    CHECK(write_bytes(&ring, pool + 2, 1) == OBSERVER_WRITTEN);
    expect_message(&ring, pool + 1, 5000);
    expect_state(&ring, 0, second_only);
    expect_message(&ring, pool + 2, 1);
    expect_state(&ring, 1, all_empty);
    free(ring.base);
}

static void
a_ring_without_the_format_is_refused(void)
{
    static const struct { uint16_t read_pos, write_pos, values[4]; } rings[] = {
        // The position of the writer is outside
        { 0, 4, { 1, EMPTY, EMPTY, EMPTY } },
        { 0, 5, { 1, EMPTY, EMPTY, EMPTY } },
        { 3, 0xFFFF, { 1, 1, 1, 1 } },
        // No length
        { 0, 1, { 0, EMPTY, EMPTY, EMPTY } },
        { 0, 1, { FURTHER, EMPTY, EMPTY, EMPTY } },
        { 0, 1, { EMPTY, EMPTY, EMPTY, EMPTY } },
        { 0, 1, { 0xFFFF, EMPTY, EMPTY, EMPTY } },
        // More segments than are written, or than there are up to the end
        { 0, 1, { 5000, EMPTY, EMPTY, EMPTY } },
        { 0, 1, { 4097, EMPTY, EMPTY, EMPTY } },
        { 1, 3, { EMPTY, 8193, FURTHER, EMPTY } },
        { 3, 1, { EMPTY, EMPTY, EMPTY, 5000 } },
        { 3, 0, { EMPTY, EMPTY, EMPTY, 4097 } },
        { 2, 0, { EMPTY, EMPTY, 8193, FURTHER } },
        { 2, 1, { EMPTY, EMPTY, 65532, FURTHER } },
        // Segments left out: up to the end, and a message at 0
        { 2, 1, { 1, EMPTY, FURTHER, EMPTY } },
        { 2, 0, { 1, EMPTY, FURTHER, EMPTY } },
        { 2, 0, { 1, EMPTY, FURTHER, FURTHER } },
        { 2, 1, { FURTHER, EMPTY, FURTHER, FURTHER } },
        { 2, 1, { 0, EMPTY, FURTHER, FURTHER } },
        { 2, 1, { 4097, EMPTY, FURTHER, FURTHER } },
    };
    size_t i;
    uint32_t k;

    for (i = 0; i < COUNT(rings); i++) {
        Ring ring = new_ring(4);

        ring.reader.read_pos = rings[i].read_pos;
        *field(&ring, 78) = rings[i].read_pos;
        *field(&ring, 76) = rings[i].write_pos;
        for (k = 0; k < 4; k++) *value(&ring, k) = rings[i].values[k];
        expect_nothing(&ring, 65535, -1);
        free(ring.base);
    }
}

static void
a_message_longer_than_the_buffer_is_refused(void)
{
    static const uint32_t lengths[] = { 1, DECIDER_MAX_VERDICT, 4096, 4097 };
    size_t i;

    for (i = 0; i < COUNT(lengths); i++) {
        Ring ring = new_ring(DECIDER_SEGMENTS);

        CHECK(write_bytes(&ring, pool, lengths[i]) == OBSERVER_WRITTEN);
        expect_nothing(&ring, lengths[i] - 1, -1);
        expect_message(&ring, pool, lengths[i]);
        free(ring.base);
    }
}

static void
read_pos_is_never_read_back(void)
{
    uint32_t i;
    Ring ring = new_ring(5);

    for (i = 0; i < 1000; i++) {
        CHECK(write_bytes(&ring, pool + i, 1 + i % 8192) == OBSERVER_WRITTEN);
        *field(&ring, 78) = (uint16_t)next_random();
        *field(&ring, 80) = (uint16_t)next_random();
        expect_message(&ring, pool + i, 1 + i % 8192);
        CHECK(*field(&ring, 78) == ring.writer.write_pos);
    }
    free(ring.base);
}

static void
random_rings_are_read_inside_of_their_memory(void)
{
    static const uint16_t special[] = { 0, 1, 4096, 4097, 8192, 8193, 65532, FURTHER, FURTHER, FURTHER, EMPTY, 0xFFFF };
    uint32_t results[3] = { 0 };
    uint32_t round;
    uint32_t i;

    for (round = 0; round < 200000; round++) {
        Ring ring = { 0 };
        size_t size = round % 2 == 0 ? DECIDER_MAX_VERDICT : 65532;
        unsigned char *out = allocate(size);
        size_t length = 0;
        int result;

        ring.segments = random_between(2, 6);
        ring.bytes = 82 + ((size_t)ring.segments + 1) * SEGMENT;
        ring.base = allocate(ring.bytes);
        CHECK(decider_ring_init(&ring.reader, ring.base, ring.bytes, (uint16_t)ring.segments) == 0);
        ring.reader.read_pos = (uint16_t)random_between(0, ring.segments - 1);
        *field(&ring, 76) = (uint16_t)random_between(0, ring.segments);
        for (i = 0; i < ring.segments; i++) {
            *value(&ring, i) = next_random() % 4 == 0
                ? (uint16_t)next_random()
                : special[random_between(0, COUNT(special) - 1)];
        }
        result = decider_ring_read(&ring.reader, out, size, &length);
        CHECK(result >= -1 && result <= 1);
        if (result == 1) CHECK(length >= 1 && length <= size);
        CHECK(ring.reader.read_pos < ring.segments);
        results[result + 1]++;
        free(ring.base);
        free(out);
    }
    CHECK(results[0] > 0 && results[1] > 0 && results[2] > 0);
}

static void
a_ring_that_does_not_fit_is_refused(void)
{
    size_t bytes = 82 + (size_t)2049 * SEGMENT;
    unsigned char *base = calloc(1, bytes + 8);
    DeciderRing ring;
    size_t i;

    CHECK(base != NULL);
    CHECK(DECIDER_BYTES == 82 + (DECIDER_SEGMENTS + 1) * SEGMENT);
    CHECK(decider_ring_init(&ring, NULL, bytes, 2) == -1);
    for (i = 1; i < 8; i++) CHECK(decider_ring_init(&ring, base + i, bytes, 2) == -1);
    CHECK(decider_ring_init(&ring, base, 82 + 3 * SEGMENT - 1, 2) == -1);
    CHECK(decider_ring_init(&ring, base, bytes - 1, 2048) == -1);
    CHECK(decider_ring_init(&ring, base, 0, 2) == -1);
    CHECK(decider_ring_init(&ring, base, bytes, 0) == -1);
    CHECK(decider_ring_init(&ring, base, bytes, 1) == -1);
    CHECK(decider_ring_init(&ring, base, SIZE_MAX, 2049) == -1);
    CHECK(decider_ring_init(&ring, base, SIZE_MAX, 65535) == -1);
    CHECK(decider_ring_init(&ring, base, 82 + 3 * SEGMENT, 2) == 0);
    CHECK(decider_ring_init(&ring, base, bytes, 2048) == 0);
    CHECK(ring.base == base && ring.segments == 2048 && ring.read_pos == 0);
    for (i = 0; i < bytes; i++) CHECK(base[i] == 0);
    free(base);
}

static void
put16(unsigned char *out, uint32_t number)
{
    out[0] = (unsigned char)number;
    out[1] = (unsigned char)(number >> 8);
}

static void
put64(unsigned char *out, uint64_t number)
{
    int i;

    for (i = 0; i < 8; i++) out[i] = (unsigned char)(number >> (8 * i));
}

/// Makes a verdict that blocks with a page, with texts of these lengths. The caller frees it.
static unsigned char *
new_verdict(uint32_t title, uint32_t body, uint32_t location, size_t *length)
{
    unsigned char *message;

    *length = HEAD_BYTES + title + body + location;
    message = allocate(*length);
    memcpy(message, "\x01\x90\x14\x13\x12\x11\x02\x02\xAD\x01\x01\x03\x3C\x01", 14);
    memcpy(message + 14, "01234567-89ab-4cde-8fAB-CDEF00000001", 36);
    put16(message + 50, title);
    put16(message + 52, body);
    put16(message + 54, location);
    put64(message + 56, 0);
    memcpy(message + HEAD_BYTES, pool, title + body + location);
    return message;
}

/// Makes a release of so many bytes of the body, or room for them. The caller frees it.
static unsigned char *
new_number(int step, uint64_t cleared, size_t *length)
{
    unsigned char *message = new_verdict(0, 0, 0, length);

    message[6] = (unsigned char)step;
    memset(message + 7, 0, 7);
    put64(message + 56, cleared);
    return message;
}

/// Checks that a message is refused, and that session and verdict stay as they are.
static void
expect_refused(const unsigned char *message, size_t length)
{
    DeciderVerdict verdict;
    DeciderVerdict before;
    uint32_t session = 77;

    memset(&verdict, 0x55, sizeof(verdict));
    memset(&before, 0x55, sizeof(before));
    CHECK(decider_parse(message, length, &session, &verdict) == -1);
    CHECK(session == 77 && memcmp(&verdict, &before, sizeof(verdict)) == 0);
}

static void
a_verdict_has_all_its_parts(void)
{
    static const uint16_t lengths[][3] = {
        { 0, 0, 0 }, { 1, 2, 3 }, { 255, 1024, 512 }, { 255, 0, 0 }, { 0, 1024, 0 }, { 0, 0, 512 }
    };
    size_t i;

    CHECK(DECIDER_MAX_VERDICT == HEAD_BYTES + 255 + 1024 + 512);
    for (i = 0; i < COUNT(lengths); i++) {
        DeciderVerdict v;
        uint32_t session = 0;
        size_t length;
        unsigned char *message = new_verdict(lengths[i][0], lengths[i][1], lengths[i][2], &length);

        CHECK(decider_parse(message, length, &session, &v) == 0);
        CHECK(session == 0x11121314);
        CHECK(v.step == DECIDER_STEP_END && v.verdict == DECIDER_BLOCK);
        CHECK(v.status == 429 && v.form == DECIDER_FORM_PAGE && v.retry_after == 316);
        CHECK(v.flags == (DECIDER_FLAG_ID_HEADER | DECIDER_FLAG_ID_IN_LOCATION));
        CHECK(memcmp(v.id, "01234567-89ab-4cde-8fAB-CDEF00000001", 36) == 0 && v.cleared == 0);
        CHECK(v.title_len == lengths[i][0] && v.body_len == lengths[i][1] && v.location_len == lengths[i][2]);
        CHECK(v.title == message + HEAD_BYTES);
        CHECK(v.body == v.title + v.title_len);
        CHECK(v.location == v.body + v.body_len);
        CHECK(v.location + v.location_len == message + length);
        free(message);
    }
}

static void
a_release_has_its_bytes(void)
{
    static const uint64_t numbers[] = { 0, 1, 65536, 0x0102030405060708, UINT64_MAX };
    size_t length;
    size_t i;
    unsigned char *message;

    for (i = 0; i < 2 * COUNT(numbers); i++) {
        DeciderVerdict v;
        uint32_t session = 0;
        int step = i % 2 == 0 ? DECIDER_STEP_CLEARED : DECIDER_STEP_ROOM;

        message = new_number(step, numbers[i / 2], &length);
        CHECK(decider_parse(message, length, &session, &v) == 0);
        CHECK(session == 0x11121314 && v.step == step && v.verdict == DECIDER_CONTINUE);
        CHECK(v.cleared == numbers[i / 2]);
        CHECK(v.status == 0 && v.form == 0 && v.flags == 0 && v.retry_after == 0);
        CHECK(v.title_len == 0 && v.body_len == 0 && v.location_len == 0);
        free(message);
    }

    // All other fields but the id are 0
    message = new_number(DECIDER_STEP_ROOM, 65536, &length);
    for (i = 7; i < 56; i++) {
        if (i >= 14 && i < 50) continue;
        message[i] = 1;
        expect_refused(message, length);
        message[i] = 0;
    }
    free(message);

    // Also if the message has the text
    message = new_verdict(1, 0, 0, &length);
    message[6] = DECIDER_STEP_CLEARED;
    memset(message + 7, 0, 7);
    expect_refused(message, length);
    free(message);
}

static void
only_a_release_has_cleared_bytes(void)
{
    static const unsigned char kinds[][2] = {
        { DECIDER_STEP_HEAD, DECIDER_CONTINUE },
        { DECIDER_STEP_HEAD, DECIDER_PASS },
        { DECIDER_STEP_HEAD, DECIDER_BLOCK },
        { DECIDER_STEP_END, DECIDER_PASS },
        { DECIDER_STEP_END, DECIDER_BLOCK }
    };
    size_t length;
    size_t i;
    size_t j;
    unsigned char *message = new_verdict(0, 0, 0, &length);
    DeciderVerdict v;
    uint32_t session;

    for (i = 0; i < COUNT(kinds); i++) {
        message[6] = kinds[i][0];
        message[7] = kinds[i][1];
        put16(message + 8, kinds[i][1] == DECIDER_BLOCK ? 403 : 0);
        CHECK(decider_parse(message, length, &session, &v) == 0 && v.cleared == 0);
        for (j = 56; j < 64; j++) {
            message[j] = 1;
            expect_refused(message, length);
            message[j] = 0;
        }
    }
    free(message);
}

static void
every_length_one_off_is_refused(void)
{
    static const uint16_t lengths[][3] = { { 0, 0, 0 }, { 10, 20, 30 }, { 255, 1024, 512 } };
    static const uint32_t limits[] = { 255, 1024, 512 };
    size_t i;
    size_t j;
    size_t length;
    size_t cut;
    unsigned char *message;
    unsigned char *other;

    for (i = 0; i < COUNT(lengths); i++) {
        message = new_verdict(lengths[i][0], lengths[i][1], lengths[i][2], &length);

        // The message is shorter than it says, by any number of bytes, or longer
        for (cut = 0; cut < length; cut++) {
            other = allocate(cut);
            memcpy(other, message, cut);
            expect_refused(other, cut);
            free(other);
        }
        other = allocate(length + 1);
        memcpy(other, message, length);
        other[length] = 0;
        expect_refused(other, length + 1);
        free(other);

        // One of the lengths in it is one more or one less, and 65535
        for (j = 0; j < 3; j++) {
            put16(message + 50 + 2 * j, lengths[i][j] + 1u);
            expect_refused(message, length);
            put16(message + 50 + 2 * j, lengths[i][j] - 1u);
            expect_refused(message, length);
            put16(message + 50 + 2 * j, 65535);
            expect_refused(message, length);
            put16(message + 50 + 2 * j, lengths[i][j]);
        }
        free(message);
    }

    // A text is one byte over its limit, and the message has this byte
    for (j = 0; j < 3; j++) {
        message = new_verdict(
            j == 0 ? limits[0] + 1 : 0, j == 1 ? limits[1] + 1 : 0, j == 2 ? limits[2] + 1 : 0, &length
        );
        expect_refused(message, length);
        free(message);
    }
}

/// Whether the numbers belong to a verdict.
static int
is_known(uint32_t step, uint32_t verdict, uint32_t status, uint32_t form, uint32_t flags)
{
    if (step == 3 || step == 4) return verdict == 0 && status == 0 && form == 0 && flags == 0;
    if (step != 1 && step != 2) return 0;
    if (form > 2 || flags > 3) return 0;
    if (verdict == 0) return step == 1 && status == 0;
    if (verdict == 1) return status == 0;
    return verdict == 2 && status >= 100 && status <= 599;
}

static void
unknown_values_are_refused(void)
{
    static const uint32_t statuses[] = { 0, 1, 99, 100, 403, 599, 600, 65535 };
    size_t length;
    unsigned char *message = new_verdict(1, 2, 3, &length);
    unsigned char *copy = allocate(length);
    uint32_t step;
    uint32_t verdict;
    uint32_t form;
    uint32_t flags;
    uint32_t i;
    size_t s;

    // Steps 3 and 4 are in a_release_has_its_bytes
    for (step = 0; step <= 5; step++) {
        if (step == DECIDER_STEP_CLEARED || step == DECIDER_STEP_ROOM) continue;
        for (verdict = 0; verdict <= 3; verdict++) {
            for (s = 0; s < COUNT(statuses); s++) {
                for (form = 0; form <= 3; form++) {
                    for (flags = 0; flags <= 4; flags++) {
                        DeciderVerdict v;
                        uint32_t session;

                        memcpy(copy, message, length);
                        copy[6] = (unsigned char)step;
                        copy[7] = (unsigned char)verdict;
                        put16(copy + 8, statuses[s]);
                        copy[10] = (unsigned char)form;
                        copy[11] = (unsigned char)flags;
                        if (!is_known(step, verdict, statuses[s], form, flags)) {
                            expect_refused(copy, length);
                            continue;
                        }
                        CHECK(decider_parse(copy, length, &session, &v) == 0);
                        CHECK(v.step == step && v.verdict == verdict && v.status == statuses[s]);
                        CHECK(v.form == form && v.flags == flags);
                    }
                }
            }
        }
    }

    // Another kind, and all other values of the fields of one byte
    for (i = 0; i < 65536; i++) {
        memcpy(copy, message, length);
        put16(copy, i);
        if (i != 0x9001) expect_refused(copy, length);
    }
    for (i = 4; i < 256; i++) {
        for (s = 6; s <= 11; s++) {
            if (s == 8 || s == 9) continue; // the status
            memcpy(copy, message, length);
            copy[s] = (unsigned char)i;
            expect_refused(copy, length);
        }
    }
    free(copy);
    free(message);
}

static void
the_id_of_a_block_is_a_uuid(void)
{
    static const unsigned char others[] = { 0, '\r', '\n', ' ', '/', ':', '@', 'G', '`', 'g', 0x7F, 0xFF };
    size_t length;
    unsigned char *message = new_verdict(0, 0, 0, &length);
    size_t i;
    size_t j;
    DeciderVerdict v;
    uint32_t session;

    for (i = 0; i < 36; i++) {
        int is_hyphen = i == 8 || i == 13 || i == 18 || i == 23;
        unsigned char was = message[14 + i];

        for (j = 0; j < sizeof(others); j++) {
            message[14 + i] = others[j];
            expect_refused(message, length);
        }
        message[14 + i] = is_hyphen ? '0' : '-';
        expect_refused(message, length);
        message[14 + i] = was;
    }
    CHECK(decider_parse(message, length, &session, &v) == 0);

    // A verdict that does not block needs none
    memset(message + 6, 0, 44);
    message[6] = DECIDER_STEP_HEAD;
    CHECK(decider_parse(message, length, &session, &v) == 0 && v.verdict == DECIDER_CONTINUE);
    message[7] = DECIDER_PASS;
    CHECK(decider_parse(message, length, &session, &v) == 0 && v.verdict == DECIDER_PASS);
    free(message);
}

/// 1 million messages: random bytes, and verdicts and releases with some other bytes or another length.
static void
random_messages_are_read_inside_of_their_memory(void)
{
    uint32_t valid = 0;
    uint32_t refused = 0;
    uint32_t round;
    uint32_t i;

    for (round = 0; round < 1000000; round++) {
        size_t length;
        unsigned char *message;
        DeciderVerdict v;
        uint32_t session;
        int result;

        if (round % 4 == 0) {
            length = random_between(0, 200);
            message = allocate(length);
            for (i = 0; i < length; i++) message[i] = (unsigned char)next_random();
            if (length >= 2) put16(message, 0x9001);
        } else {
            size_t full;
            unsigned char *whole = round % 8 == 7
                ? new_number(round % 16 == 7 ? DECIDER_STEP_CLEARED : DECIDER_STEP_ROOM, next_random(), &full)
                : new_verdict(random_between(0, 260), random_between(0, 40), random_between(0, 40), &full);

            for (i = random_between(0, 2); i > 0; i--) {
                whole[random_between(0, HEAD_BYTES - 1)] = (unsigned char)next_random();
            }
            length = round % 4 == 1 ? random_between(0, (uint32_t)full) : full;
            message = allocate(length);
            memcpy(message, whole, length);
            free(whole);
        }

        result = decider_parse(message, length, &session, &v);
        CHECK(result == 0 || result == -1);
        if (result == 0) {
            CHECK(is_known(v.step, v.verdict, v.status, v.form, v.flags));
            CHECK(v.step == DECIDER_STEP_CLEARED || v.step == DECIDER_STEP_ROOM || v.cleared == 0);
            CHECK(v.title_len <= 255 && v.body_len <= 1024 && v.location_len <= 512);
            CHECK(v.title == message + HEAD_BYTES && v.body == v.title + v.title_len);
            CHECK(v.location == v.body + v.body_len && v.location + v.location_len == message + length);
            valid++;
        } else {
            refused++;
        }
        free(message);
    }
    CHECK(valid > 100000 && refused > 100000);
}

static void
the_bytes_of_hello_are_fixed(void)
{
    // Other bytes at every place, so that an exchanged or missing one shows
    static const unsigned char expected[32] = {
        0x4F, 0x41, 0x53, 0x4F, 0x02, 0x00, 0x02, 0x01, 0x04, 0x03, 0x00, 0x02,
        0x14, 0x13, 0x12, 0x11, 0x24, 0x23, 0x22, 0x21, 0x34, 0x33, 0x32, 0x31,
        0x80, 0x00, 0x52, 0x51, 0x44, 0x43, 0x42, 0x41
    };
    unsigned char *out = allocate(32);

    decider_hello(out, 0x0102, 0x0304, 0x11121314, 0x21222324, 0x31323334, 0x5152, 0x41424344);
    CHECK(memcmp(out, expected, 32) == 0);
    free(out);
}

static const unsigned char ready_answer[28] = {
    0x4F, 0x41, 0x53, 0x52, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x52, 0x10, 0x20, 0x00,
    0x80, 0x00, 0x00, 0x00, 0x52, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00
};

/// Checks an answer that lies in memory of its size.
static int
check_answer(const unsigned char *in, size_t length)
{
    unsigned char *copy = allocate(length);
    int status;

    memcpy(copy, in, length);
    status = decider_check_answer(copy, length);
    free(copy);
    return status;
}

static void
an_answer_is_read_in_two_parts(void)
{
    unsigned char in[29] = { 0 };
    uint32_t status;
    uint32_t version;
    size_t length;

    CHECK(check_answer(ready_answer, 16) == 0);
    CHECK(check_answer(ready_answer, 28) == 0);

    // A refusal has only the first part, and an older agent writes its own version
    memcpy(in, "OASR", 4);
    for (version = 0; version <= 3; version++) {
        in[4] = (unsigned char)version;
        for (status = 1; status <= 6; status++) {
            int is_valid = (version == 1 || version == 2) && status <= 4;

            in[6] = (unsigned char)status;
            CHECK(check_answer(in, 16) == (is_valid ? (int)status : -1));
            CHECK(check_answer(in, 28) == -1);
        }
    }

    // Other lengths
    memcpy(in, ready_answer, 28);
    for (length = 0; length <= 29; length++) {
        if (length != 16 && length != 28) CHECK(check_answer(in, length) == -1);
    }
}

static void
an_answer_with_another_value_is_refused(void)
{
    unsigned char in[28];
    uint32_t i;
    uint32_t other;

    for (i = 0; i < 28; i++) {
        for (other = 0; other < 256; other++) {
            if (other == ready_answer[i]) continue;
            memcpy(in, ready_answer, 28);
            in[i] = (unsigned char)other;
            CHECK(check_answer(in, 28) == -1);
            if (i < 16) CHECK(check_answer(in, 16) == (i == 6 && other <= 4 ? (int)other : -1));
        }
    }
}

enum { THREAD_MESSAGES = 100000 };

static uint32_t
thread_length(uint32_t number)
{
    return 4 + number * 7919 % (DECIDER_MAX_VERDICT - 3);
}

static void *
writer_thread(void *argument)
{
    Ring *ring = argument;
    uint32_t number;

    for (number = 0; number < THREAD_MESSAGES; number++) {
        const char *fragments[] = { (const char *)&number, (const char *)pool + number % 1000 };
        uint16_t sizes[] = { 4, (uint16_t)(thread_length(number) - 4) };
        ObserverResult result;

        while ((result = observer_ring_write(&ring->writer, fragments, sizes, 2)) == OBSERVER_FULL) sched_yield();
        CHECK(result == OBSERVER_WRITTEN);
    }
    return NULL;
}

static void
two_threads(void)
{
    unsigned char out[DECIDER_MAX_VERDICT];
    pthread_t writer;
    uint32_t number;
    size_t length;
    Ring ring = new_ring(DECIDER_SEGMENTS);

    CHECK(pthread_create(&writer, NULL, writer_thread, &ring) == 0);
    for (number = 0; number < THREAD_MESSAGES; number++) {
        int result;

        while ((result = decider_ring_read(&ring.reader, out, sizeof(out), &length)) == 0) sched_yield();
        CHECK(result == 1 && length == thread_length(number));
        CHECK(memcmp(out, &number, 4) == 0);
        CHECK(memcmp(out + 4, pool + number % 1000, length - 4) == 0);
    }
    CHECK(pthread_join(writer, NULL) == 0);
    CHECK(decider_ring_read(&ring.reader, out, sizeof(out), &length) == 0);
    free(ring.base);
}

static void
the_segments_in_use_are_counted(void)
{
    uint32_t w;
    uint32_t r;
    Ring ring = new_ring(5);

    for (w = 0; w < 5; w++) {
        for (r = 0; r < 5; r++) {
            ring.writer.write_pos = (uint16_t)w;
            *field(&ring, 78) = (uint16_t)r;
            *field(&ring, 76) = 0xAAAA; // the position of the writer is not loaded
            CHECK(decider_ring_in_use(&ring.writer) == (int)(w >= r ? w - r : w + 5 - r));
        }
    }
    for (r = 5; r <= 0xFFFF; r++) {
        *field(&ring, 78) = (uint16_t)r;
        CHECK(decider_ring_in_use(&ring.writer) == -1);
    }
    free(ring.base);

    ring = new_ring(5);
    CHECK(decider_ring_in_use(&ring.writer) == 0);
    CHECK(write_bytes(&ring, pool, 1) == OBSERVER_WRITTEN);
    CHECK(write_bytes(&ring, pool, SEGMENT + 1) == OBSERVER_WRITTEN);
    CHECK(decider_ring_in_use(&ring.writer) == 3);
    expect_message(&ring, pool, 1);
    CHECK(decider_ring_in_use(&ring.writer) == 2);
    free(ring.base);
}

#define TEST(name) { #name, name }

static const struct { const char *name; void (*run)(void); } tests[] = {
    TEST(what_is_written_is_read_at_every_position),
    TEST(a_message_after_the_end_of_the_ring_is_read),
    TEST(a_ring_without_the_format_is_refused),
    TEST(a_message_longer_than_the_buffer_is_refused),
    TEST(read_pos_is_never_read_back),
    TEST(random_rings_are_read_inside_of_their_memory),
    TEST(a_ring_that_does_not_fit_is_refused),
    TEST(a_verdict_has_all_its_parts),
    TEST(a_release_has_its_bytes),
    TEST(only_a_release_has_cleared_bytes),
    TEST(every_length_one_off_is_refused),
    TEST(unknown_values_are_refused),
    TEST(the_id_of_a_block_is_a_uuid),
    TEST(random_messages_are_read_inside_of_their_memory),
    TEST(the_bytes_of_hello_are_fixed),
    TEST(an_answer_is_read_in_two_parts),
    TEST(an_answer_with_another_value_is_refused),
    TEST(the_segments_in_use_are_counted),
    TEST(two_threads),
};

int
main(int argc, char **argv)
{
    size_t passed = 0;
    size_t i;

    random_state = 1;
    for (i = 0; i < sizeof(pool); i++) pool[i] = (unsigned char)next_random();
    for (i = 0; i < COUNT(tests); i++) {
        test_name = tests[i].name;
        if (argc > 1 && strcmp(argv[1], test_name) != 0) continue;
        random_state = 1;
        tests[i].run();
        printf("passed %s\n", test_name);
        fflush(stdout);
        passed++;
    }
    if (passed == 0) {
        printf("FAILED: there is no test with this name\n");
        return 1;
    }
    return 0;
}
