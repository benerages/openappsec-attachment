// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_ring.c
#include "ngx_cp_decider_ring.h"

#include <string.h>

#define SEGMENT_BYTES 4096u
#define MAX_SEGMENTS 2048
#define WRITE_POS_OFFSET 76
#define READ_POS_OFFSET 78
#define VALUES_OFFSET 82
#define DATA_OFFSET 4178
#define VALUE_FURTHER 0xFFFDu
#define VALUE_EMPTY 0xFFFEu
#define MAX_MESSAGE 65532u

#define PROTOCOL_VERSION 2
#define OBSERVER_VERSION 1
#define MAX_STATUS 4

#define KIND_VERDICT 0x9001
#define ID_OFFSET 14
#define ID_BYTES 36
#define TEXTS_OFFSET 64
#define MAX_TITLE 255
#define MAX_BODY 1024
#define MAX_LOCATION 512

// The numbers in the ring are little endian and are stored as they are in memory
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "the ring needs a little endian processor");
_Static_assert(DECIDER_BYTES == VALUES_OFFSET + (DECIDER_SEGMENTS + 1) * SEGMENT_BYTES, "the size of the ring");
_Static_assert(DECIDER_MAX_VERDICT == TEXTS_OFFSET + MAX_TITLE + MAX_BODY + MAX_LOCATION, "the longest verdict");

/// A field of 16 bits in the shared memory. All of them stand at even offsets.
static uint16_t *
ring_field(const DeciderRing *ring, uint32_t offset)
{
    return (uint16_t *)(void *)(ring->base + offset);
}

/// Loads the value of a segment. The other process can store another one at any time, so each is only loaded once.
static uint32_t
load_value(const DeciderRing *ring, uint32_t segment)
{
    return __atomic_load_n(ring_field(ring, VALUES_OFFSET + 2 * segment), __ATOMIC_RELAXED);
}

static void
store_empty(const DeciderRing *ring, uint32_t from, uint32_t to)
{
    for (; from < to; from++) {
        __atomic_store_n(ring_field(ring, VALUES_OFFSET + 2 * from), (uint16_t)VALUE_EMPTY, __ATOMIC_RELAXED);
    }
}

/// Stores a number of so many bytes, little endian, and returns the place behind it.
static unsigned char *
put(unsigned char *out, uint32_t number, unsigned int bytes)
{
    for (; bytes > 0; bytes--) {
        *out++ = (unsigned char)number;
        number >>= 8;
    }
    return out;
}

/// Loads a number of so many bytes, little endian.
static uint64_t
get(const unsigned char *in, unsigned int bytes)
{
    uint64_t number = 0;

    while (bytes > 0) number = number << 8 | in[--bytes];
    return number;
}

int
decider_ring_init(DeciderRing *ring, void *base, size_t bytes, uint16_t segments)
{
    if (base == NULL || (uintptr_t)base % 8 != 0) return -1;
    if (segments < 2 || segments > MAX_SEGMENTS) return -1;
    if (bytes < VALUES_OFFSET + ((size_t)segments + 1) * SEGMENT_BYTES) return -1;

    ring->base = base;
    ring->segments = segments;
    ring->read_pos = 0;
    return 0;
}

int
decider_ring_read(DeciderRing *ring, unsigned char *out, size_t size, size_t *length)
{
    uint32_t segments = ring->segments;
    uint32_t r = ring->read_pos;
    uint32_t at = r;
    uint32_t w;
    uint32_t v;
    uint32_t n;
    uint32_t i;

    // Step 1: the position of the writer, loaded once
    w = __atomic_load_n(ring_field(ring, WRITE_POS_OFFSET), __ATOMIC_ACQUIRE);
    if (w >= segments) return -1;
    if (w == r) return 0;

    // Step 2: the first segment of the message, after the ones that are left out
    v = load_value(ring, r);
    if (v == VALUE_FURTHER && w < r) {
        if (w == 0) return -1;
        for (i = r + 1; i < segments; i++) {
            if (load_value(ring, i) != VALUE_FURTHER) return -1;
        }
        at = 0;
        v = load_value(ring, 0);
    }

    // Step 3: the length
    if (v == 0 || v > MAX_MESSAGE || v > size) return -1;
    n = (v + SEGMENT_BYTES - 1) / SEGMENT_BYTES;
    if (n > (w > at ? w : segments) - at) return -1;

    // Step 4: the copy
    memcpy(out, ring->base + DATA_OFFSET + (size_t)at * SEGMENT_BYTES, v);

    // Step 5: the segments are empty again
    if (at != r) store_empty(ring, r, segments);
    store_empty(ring, at, at + n);

    // Step 6: the new position, the last store
    r = at + n == segments ? 0 : at + n;
    ring->read_pos = (uint16_t)r;
    __atomic_store_n(ring_field(ring, READ_POS_OFFSET), (uint16_t)r, __ATOMIC_RELEASE);
    *length = v;
    return 1;
}

int
decider_ring_in_use(const ObserverRing *ring)
{
    uint32_t segments = ring->segments;
    uint32_t w = ring->write_pos;
    uint32_t r = __atomic_load_n((uint16_t *)(void *)(ring->base + READ_POS_OFFSET), __ATOMIC_ACQUIRE);

    if (r >= segments) return -1;
    return (int)(w >= r ? w - r : w + segments - r);
}

static int
is_uuid(const unsigned char *id)
{
    size_t i;

    for (i = 0; i < ID_BYTES; i++) {
        unsigned char c = id[i];

        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return 0;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

/// Whether the values of a verdict belong together.
static int
is_valid(const DeciderVerdict *v)
{
    if (v->form > DECIDER_FORM_REDIRECT) return 0;
    if (v->flags > (DECIDER_FLAG_ID_HEADER | DECIDER_FLAG_ID_IN_LOCATION)) return 0;
    if (v->title_len > MAX_TITLE || v->body_len > MAX_BODY || v->location_len > MAX_LOCATION) return 0;

    if (v->step == DECIDER_STEP_CLEARED || v->step == DECIDER_STEP_ROOM) {
        return v->verdict == DECIDER_CONTINUE && v->status == 0 && v->form == 0 && v->flags == 0
            && v->retry_after == 0 && v->title_len == 0 && v->body_len == 0 && v->location_len == 0;
    }

    if ((v->step != DECIDER_STEP_HEAD && v->step != DECIDER_STEP_END) || v->cleared != 0) return 0;
    switch (v->verdict) {
        case DECIDER_CONTINUE: return v->step == DECIDER_STEP_HEAD && v->status == 0;
        case DECIDER_PASS: return v->status == 0;
        case DECIDER_BLOCK: return v->status >= 100 && v->status <= 599 && is_uuid((const unsigned char *)v->id);
        default: return 0;
    }
}

int
decider_parse(const unsigned char *message, size_t length, uint32_t *session, DeciderVerdict *verdict)
{
    DeciderVerdict v;

    if (length < TEXTS_OFFSET || get(message, 2) != KIND_VERDICT) return -1;

    v.step = message[6];
    v.verdict = message[7];
    v.status = (uint16_t)get(message + 8, 2);
    v.form = message[10];
    v.flags = message[11];
    v.retry_after = (uint16_t)get(message + 12, 2);
    memcpy(v.id, message + ID_OFFSET, ID_BYTES);
    v.title_len = (uint16_t)get(message + 50, 2);
    v.body_len = (uint16_t)get(message + 52, 2);
    v.location_len = (uint16_t)get(message + 54, 2);
    v.cleared = get(message + 56, 8);
    if (length != TEXTS_OFFSET + (size_t)v.title_len + v.body_len + v.location_len || !is_valid(&v)) return -1;

    v.title = message + TEXTS_OFFSET;
    v.body = v.title + v.title_len;
    v.location = v.body + v.body_len;
    *session = (uint32_t)get(message + 2, 4);
    *verdict = v;
    return 0;
}

void
decider_hello(
    unsigned char out[32],
    uint16_t worker,
    uint16_t workers,
    uint32_t pid,
    uint32_t uid,
    uint32_t gid,
    uint16_t room_kib,
    uint32_t timeout_ms
)
{
    // The first 24 bytes are those of the observer, with another version
    observer_hello(out, worker, workers, pid, uid, gid);
    put(out + 4, PROTOCOL_VERSION, 2);
    out = put(out + 24, DECIDER_SEGMENTS, 2);
    out = put(out, room_kib, 2);
    put(out, timeout_ms, 4);
}

int
decider_check_answer(const unsigned char *in, size_t length)
{
    uint64_t version;
    uint64_t status;

    if (length != DECIDER_REFUSED_BYTES && length != DECIDER_READY_BYTES) return -1;
    if (memcmp(in, "OASR", 4) != 0) return -1;

    version = get(in + 4, 2);
    status = get(in + 6, 2);
    if (status != 0) {
        // An agent that does not know version 2 answers with its own version
        if (length != DECIDER_REFUSED_BYTES || status > MAX_STATUS) return -1;
        return version == PROTOCOL_VERSION || version == OBSERVER_VERSION ? (int)status : -1;
    }

    if (version != PROTOCOL_VERSION || get(in + 8, 2) != OBSERVER_SEGMENTS) return -1;
    if (get(in + 10, 2) != SEGMENT_BYTES || get(in + 12, 4) != OBSERVER_BYTES) return -1;
    if (length == DECIDER_REFUSED_BYTES) return 0;
    if (get(in + 16, 2) != DECIDER_SEGMENTS || get(in + 18, 2) != 0) return -1;
    if (get(in + 20, 4) != DECIDER_BYTES || get(in + 24, 4) != 0) return -1;
    return 0;
}
