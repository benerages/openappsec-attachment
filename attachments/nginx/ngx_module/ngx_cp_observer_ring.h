// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_observer_ring.h
/// @brief A ring in shared memory with one writer, this module, and one reader, oas-agent. The writer never waits.
///
/// Nothing here depends on nginx. There is no global variable, no output and no system call.
#ifndef __NGX_CP_OBSERVER_RING_H__
#define __NGX_CP_OBSERVER_RING_H__

#include <stddef.h>
#include <stdint.h>

#define OBSERVER_SEGMENTS 512
#define OBSERVER_BYTES 2101330u
#define OBSERVER_MAX_RECORD 65532u

/// The side of the writer. The position is kept here and is never loaded from the shared memory.
typedef struct {
    unsigned char *base;
    uint16_t segments;
    uint16_t write_pos;
} ObserverRing;

typedef enum {
    OBSERVER_WRITTEN = 0,
    OBSERVER_FULL = 1,
    OBSERVER_TOO_LARGE = 2,
    OBSERVER_BROKEN = -1
} ObserverResult;

typedef struct {
    uint64_t sessions, written, unobserved, dropped, unsent, transparent;
} ObserverCounters;

///
/// @brief Prepares the writer for a new ring. Stores nothing in the shared memory.
/// @param[out] ring The side of the writer.
/// @param[in] base The start of the shared memory, aligned to 8.
/// @param[in] bytes The size of the shared memory.
/// @param[in] segments The number of segments, 2 to 2048.
/// @returns 0, or -1 if one of the parameters is not as described or bytes is too small.
///
int
observer_ring_init(ObserverRing *ring, void *base, size_t bytes, uint16_t segments);

///
/// @brief Writes the joined fragments as one message. Never waits.
/// @returns ObserverResult
///         - #OBSERVER_WRITTEN
///         - #OBSERVER_FULL there is no place at the moment, nothing is stored.
///         - #OBSERVER_TOO_LARGE the message is empty or over #OBSERVER_MAX_RECORD bytes, nothing is stored.
///         - #OBSERVER_BROKEN the position of the reader is outside of the ring, nothing is stored.
///
ObserverResult
observer_ring_write(ObserverRing *ring, const char *const *fragments, const uint16_t *sizes, uint8_t count);

///
/// @brief Makes the 24 bytes that the module sends first, always for #OBSERVER_SEGMENTS segments.
///
void
observer_hello(unsigned char out[24], uint16_t worker, uint16_t workers, uint32_t pid, uint32_t uid, uint32_t gid);

///
/// @brief Checks the 16 bytes of the answer to observer_hello.
/// @returns The status: 0 ready, 1 to 3 refused. -1 if the answer is not valid.
///
int
observer_check_answer(const unsigned char in[16]);

///
/// @brief Makes the record of an answer of the C++ agent. An id over 64 bytes is cut after 64.
/// @returns The number of bytes written: 21 and the id.
///
size_t
observer_answer_record(
    unsigned char out[85],
    uint32_t session,
    uint16_t verdict,
    uint32_t wait_us,
    uint64_t at_ns,
    const char *uuid,
    size_t uuid_len
);

///
/// @brief Makes the record of the end of a session.
/// @returns The number of bytes written: 11.
///
size_t
observer_done_record(unsigned char out[11], uint32_t session, uint8_t flags, uint16_t verdict, uint16_t status);

///
/// @brief Makes the record of the counters.
/// @returns The number of bytes written: 54.
///
size_t
observer_counters_record(unsigned char out[54], const ObserverCounters *counters);

#endif // __NGX_CP_OBSERVER_RING_H__
