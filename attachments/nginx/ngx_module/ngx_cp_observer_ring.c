// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_observer_ring.c
#include "ngx_cp_observer_ring.h"

#include <string.h>

#define SEGMENT_BYTES 4096u
#define MAX_SEGMENTS 2048
#define WRITE_POS_OFFSET 76
#define READ_POS_OFFSET 78
#define VALUES_OFFSET 82
#define DATA_OFFSET 4178
#define VALUE_FURTHER 0xFFFDu

#define PROTOCOL_VERSION 1
#define MAX_STATUS 3
#define KIND_ANSWER 0x8001
#define KIND_DONE 0x8002
#define KIND_COUNTERS 0x8003
#define MAX_ID_BYTES 64

// The numbers in the ring are little endian and are stored as they are in memory
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "the ring needs a little endian processor");

/// A field of 16 bits in the shared memory. All of them stand at even offsets.
static uint16_t *
ring_field(const ObserverRing *ring, uint32_t offset)
{
    return (uint16_t *)(void *)(ring->base + offset);
}

/// Stores a number of so many bytes, little endian, and returns the place behind it.
static unsigned char *
put(unsigned char *out, uint64_t number, unsigned int bytes)
{
    for (; bytes > 0; bytes--) {
        *out++ = (unsigned char)number;
        number >>= 8;
    }
    return out;
}

/// Loads a number of so many bytes, little endian.
static uint32_t
get(const unsigned char *in, unsigned int bytes)
{
    uint32_t number = 0;

    while (bytes > 0) number = number << 8 | in[--bytes];
    return number;
}

int
observer_ring_init(ObserverRing *ring, void *base, size_t bytes, uint16_t segments)
{
    if (base == NULL || (uintptr_t)base % 8 != 0) return -1;
    if (segments < 2 || segments > MAX_SEGMENTS) return -1;
    if (bytes < VALUES_OFFSET + ((size_t)segments + 1) * SEGMENT_BYTES) return -1;

    ring->base = base;
    ring->segments = segments;
    ring->write_pos = 0;
    return 0;
}

ObserverResult
observer_ring_write(ObserverRing *ring, const char *const *fragments, const uint16_t *sizes, uint8_t count)
{
    uint32_t segments = ring->segments;
    uint32_t w = ring->write_pos;
    uint32_t length = 0;
    uint32_t r;
    uint32_t n;
    uint32_t at;
    uint32_t i;
    unsigned char *data;

    // Step 1: the length
    for (i = 0; i < count; i++) length += sizes[i];
    if (length == 0 || length > OBSERVER_MAX_RECORD) return OBSERVER_TOO_LARGE;
    n = (length + SEGMENT_BYTES - 1) / SEGMENT_BYTES;

    // Step 2: the position of the reader, loaded once
    r = __atomic_load_n(ring_field(ring, READ_POS_OFFSET), __ATOMIC_ACQUIRE);
    if (r >= segments) return OBSERVER_BROKEN;

    // Step 3: the first segment
    if (w < r) {
        if (n >= r - w) return OBSERVER_FULL;
        at = w;
    } else if (n < segments - w || (n == segments - w && r > 0)) {
        at = w;
    } else if (n < r) {
        at = 0;
    } else {
        return OBSERVER_FULL;
    }

    // Step 4: the data
    data = ring->base + DATA_OFFSET + (size_t)at * SEGMENT_BYTES;
    for (i = 0; i < count; i++) {
        if (sizes[i] == 0) continue;
        memcpy(data, fragments[i], sizes[i]);
        data += sizes[i];
    }

    // Step 5: the values of the message
    *ring_field(ring, VALUES_OFFSET + 2 * at) = (uint16_t)length;
    for (i = 1; i < n; i++) *ring_field(ring, VALUES_OFFSET + 2 * (at + i)) = VALUE_FURTHER;

    // Step 6: the segments that are left out
    if (at != w) {
        for (i = w; i < segments; i++) *ring_field(ring, VALUES_OFFSET + 2 * i) = VALUE_FURTHER;
    }

    // Step 7: the new position, the last store
    w = at + n == segments ? 0 : at + n;
    ring->write_pos = (uint16_t)w;
    __atomic_store_n(ring_field(ring, WRITE_POS_OFFSET), (uint16_t)w, __ATOMIC_RELEASE);
    return OBSERVER_WRITTEN;
}

void
observer_hello(unsigned char out[24], uint16_t worker, uint16_t workers, uint32_t pid, uint32_t uid, uint32_t gid)
{
    memcpy(out, "OASO", 4);
    out = put(out + 4, PROTOCOL_VERSION, 2);
    out = put(out, worker, 2);
    out = put(out, workers, 2);
    out = put(out, OBSERVER_SEGMENTS, 2);
    out = put(out, pid, 4);
    out = put(out, uid, 4);
    put(out, gid, 4);
}

int
observer_check_answer(const unsigned char in[16])
{
    uint32_t status = get(in + 6, 2);

    if (memcmp(in, "OASR", 4) != 0 || get(in + 4, 2) != PROTOCOL_VERSION || status > MAX_STATUS) return -1;
    if (status != 0) return (int)status;
    if (get(in + 8, 2) != OBSERVER_SEGMENTS) return -1;
    if (get(in + 10, 2) != SEGMENT_BYTES || get(in + 12, 4) != OBSERVER_BYTES) return -1;
    return 0;
}

size_t
observer_answer_record(
    unsigned char out[85],
    uint32_t session,
    uint16_t verdict,
    uint32_t wait_us,
    uint64_t at_ns,
    const char *uuid,
    size_t uuid_len
)
{
    unsigned char *end = put(out, KIND_ANSWER, 2);

    if (uuid_len > MAX_ID_BYTES) uuid_len = MAX_ID_BYTES;
    end = put(end, session, 4);
    end = put(end, verdict, 2);
    end = put(end, wait_us, 4);
    end = put(end, at_ns, 8);
    end = put(end, uuid_len, 1);
    if (uuid_len > 0) memcpy(end, uuid, uuid_len);
    return (size_t)(end - out) + uuid_len;
}

size_t
observer_done_record(unsigned char out[11], uint32_t session, uint8_t flags, uint16_t verdict, uint16_t status)
{
    unsigned char *end = put(out, KIND_DONE, 2);

    end = put(end, session, 4);
    end = put(end, flags, 1);
    end = put(end, verdict, 2);
    end = put(end, status, 2);
    return (size_t)(end - out);
}

size_t
observer_counters_record(unsigned char out[54], const ObserverCounters *counters)
{
    unsigned char *end = put(out, KIND_COUNTERS, 2);

    end = put(end, 0, 4);
    end = put(end, counters->sessions, 8);
    end = put(end, counters->written, 8);
    end = put(end, counters->unobserved, 8);
    end = put(end, counters->dropped, 8);
    end = put(end, counters->unsent, 8);
    end = put(end, counters->transparent, 8);
    return (size_t)(end - out);
}
