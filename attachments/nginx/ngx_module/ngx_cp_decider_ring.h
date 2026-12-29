// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_ring.h
/// @brief The way back from oas-agent: a ring in shared memory with one writer, oas-agent, and one reader, this module.
///
/// The layout of the ring is that of ngx_cp_observer_ring.h. A message is copied out of the shared memory first, and
/// only the copy is examined. Nothing here depends on nginx. There is no global variable, no output and no system call.
#ifndef __NGX_CP_DECIDER_RING_H__
#define __NGX_CP_DECIDER_RING_H__

#include <stddef.h>
#include <stdint.h>

#include "ngx_cp_observer_ring.h"

#define DECIDER_SEGMENTS 128
#define DECIDER_BYTES 528466u
#define DECIDER_MAX_VERDICT 1855u // the longest message of a verdict
#define DECIDER_REFUSED_BYTES 16u
#define DECIDER_READY_BYTES 28u

#define DECIDER_STEP_HEAD 1
#define DECIDER_STEP_END 2
#define DECIDER_STEP_CLEARED 3 // a part of the body can go on, no verdict yet
#define DECIDER_STEP_ROOM 4 // there is room for more of the body at oas-agent, no verdict yet

#define DECIDER_ROOM_KIB 4 // so much of a body goes to oas-agent before it says that there is more room

#define DECIDER_EARLIER_PATHS 0x8000 // with the room in the greeting: a start has the paths that the request had before

#define DECIDER_CONTINUE 0
#define DECIDER_PASS 1
#define DECIDER_BLOCK 2

#define DECIDER_FORM_STATUS 0
#define DECIDER_FORM_PAGE 1
#define DECIDER_FORM_REDIRECT 2

#define DECIDER_FLAG_ID_HEADER 1
#define DECIDER_FLAG_ID_IN_LOCATION 2

#define DECIDER_WRONG_NUMBER 3 // a status: a number of decider_hello is not allowed

/// The side of the reader. The position is kept here and is never loaded from the shared memory.
typedef struct {
    unsigned char *base;
    uint16_t segments;
    uint16_t read_pos;
} DeciderRing;

/// A verdict. The texts are parts of the message that decider_parse got, without a NUL at their end.
typedef struct {
    uint8_t step, verdict, form, flags;
    uint16_t status, retry_after;
    char id[36];
    uint16_t title_len, body_len, location_len;
    uint64_t cleared; ///< With #DECIDER_STEP_ROOM the room.
    const unsigned char *title, *body, *location;
} DeciderVerdict;

///
/// @brief Prepares the reader for a new ring. Stores nothing in the shared memory.
/// @param[out] ring The side of the reader.
/// @param[in] base The start of the shared memory, aligned to 8.
/// @param[in] bytes The size of the shared memory.
/// @param[in] segments The number of segments, 2 to 2048.
/// @returns 0, or -1 if one of the parameters is not as described or bytes is too small.
///
int
decider_ring_init(DeciderRing *ring, void *base, size_t bytes, uint16_t segments);

///
/// @brief Copies the next message to out and frees its place in the ring. Never waits.
/// @param[in, out] ring The side of the reader.
/// @param[out] out Memory of this process.
/// @param[in] size The size of out. #DECIDER_MAX_VERDICT is enough for every verdict.
/// @param[out] length The length of the message, only set if there is one.
/// @returns 1 if there was a message, 0 if the ring is empty. -1 if the ring does not have the format, or if the message
/// is longer than size: then nothing is stored in the ring, and the connection has to end.
///
int
decider_ring_read(DeciderRing *ring, unsigned char *out, size_t size, size_t *length);

///
/// @brief Gives how many segments of the way to oas-agent are in use at the moment. Stores nothing.
/// @param[in] ring The side of the writer.
/// @returns 0 to N - 1, or -1 if the position of the reader is outside of the ring: then the connection has to end.
///
int
decider_ring_in_use(const ObserverRing *ring);

///
/// @brief Reads the message of a verdict.
///
/// Status, form, flags, retry_after, id and the texts only have a meaning if the verdict is #DECIDER_BLOCK. With
/// #DECIDER_STEP_CLEARED, cleared is how many bytes of the body, counted from its start, can go on; with the other
/// steps it is 0. The caller keeps the number of each session and compares it: it never gets smaller, and is never more
/// than what was sent. With #DECIDER_STEP_ROOM it is how many bytes of the body can be sent. This number never gets
/// smaller either. If it is the one before, the request waits for a place at oas-agent.
/// @param[in] message The copy that decider_ring_read made. It has to stay as long as the texts are used.
/// @param[in] length The length of the message.
/// @param[out] session The number of the session, any value.
/// @param[out] verdict The verdict.
/// @returns 0. -1 if the message is not valid: then session and verdict are left as they are, and the connection has to
/// end.
///
int
decider_parse(const unsigned char *message, size_t length, uint32_t *session, DeciderVerdict *verdict);

///
/// @brief Makes the 32 bytes that the module sends first, for OBSERVER_SEGMENTS segments to oas-agent and
/// #DECIDER_SEGMENTS segments back.
/// @param[in] room_kib #DECIDER_ROOM_KIB, or 0 if this side does not wait for #DECIDER_STEP_ROOM. With
/// #DECIDER_EARLIER_PATHS, a start can have the paths that the request had before.
///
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
);

///
/// @brief Checks the answer to decider_hello.
///
/// The caller reads #DECIDER_REFUSED_BYTES first. If they give 0, it reads on up to #DECIDER_READY_BYTES and checks all
/// of them together. Only then is the connection ready.
/// @param[in] in The answer from its first byte on.
/// @param[in] length #DECIDER_REFUSED_BYTES or #DECIDER_READY_BYTES.
/// @returns The status: 0 ready, 1 to 4 refused. -1 if the answer is not valid.
///
int
decider_check_answer(const unsigned char *in, size_t length);

#endif // __NGX_CP_DECIDER_RING_H__
