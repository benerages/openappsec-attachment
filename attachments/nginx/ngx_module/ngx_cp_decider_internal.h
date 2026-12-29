// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_internal.h
/// @brief What ngx_cp_decider.c, the connection and the requests, and ngx_cp_decider_body.c share.
#ifndef __NGX_CP_DECIDER_INTERNAL_H__
#define __NGX_CP_DECIDER_INTERNAL_H__

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_http.h>

#include "ngx_cp_decider_answer.h"
#include "ngx_cp_decider_message.h"
#include "ngx_cp_observer_ring.h"

/// From STATE_PASS on, a state is final.
typedef enum {
    STATE_CONNECTING, ///< Waits for the connection, or for room in the ring.
    STATE_HEAD, ///< The head is in the ring.
    STATE_BODY, ///< oas-agent has said "go on", and the body is on its way.
    STATE_END, ///< The same, and the whole request is in the ring.
    STATE_PASS,
    STATE_BLOCK,
    STATE_DOWN, ///< There is no verdict: waf_agent_down counts.
    STATE_REFUSED ///< The module itself refuses the request.
} State;

/// Where the body is that oas-agent has not got yet.
typedef enum {
    BODY_NONE, ///< nginx has not read anything of it in this pass.
    BODY_STORED, ///< nginx collects it. Only the mark of the end waits here.
    BODY_FLOWS, ///< It goes to the server while it arrives. What is not cleared waits in blocks.
    BODY_KEPT ///< It was read in an earlier pass, and nginx still has it.
} BodyMode;

typedef struct BodyBlock BodyBlock;

/// The body in one pass. All positions count from its start.
typedef struct {
    BodyMode mode;
    off_t length; ///< -1 if it is not known.
    uint64_t arrived; ///< So much is there for oas-agent.
    uint64_t passed; ///< BODY_FLOWS: so much was given on.
    BodyBlock *first; ///< The blocks in the order of the body. All but the last one are full.
    BodyBlock *last;
    uint64_t first_at; ///< The position where the first block begins.
    ngx_chain_t *unread; ///< Buffers of nginx that are not in a block yet.
    ngx_chain_t *free; ///< Own buffers.
    ngx_chain_t *busy; ///< Own buffers that the server has not taken yet.
    const ngx_chain_t *head; ///< The chain of nginx, and the place in it that was read last.
    const ngx_chain_t *place;
    uint64_t head_at;
    uint64_t place_at;
    unsigned is_reading:1; ///< nginx reads it in this pass.
    unsigned end_seen:1; ///< All of it has arrived.
    unsigned end_passed:1; ///< The mark of the end was given on.
} DeciderBody;

/// What belongs to a main request, in its memory. A request has one of it, and a new session for each pass.
typedef struct {
    ngx_rbtree_node_t node; ///< In the tree of sessions, with the number of the session as key.
    ngx_queue_t queue; ///< In the queue of requests that wait for the connection or for room, or in the one of bodies.
    ngx_event_t wake;
    ngx_event_t still; ///< Stops the time of the client when the whole body is there.
    ngx_event_t timer;
    ngx_http_request_t *request;
    DeciderPaths *paths;
    ngx_str_t path; ///< The path of this pass.
    State state;
    uint32_t session; ///< The number of the session, once it is listed.
    ngx_uint_t segments; ///< What the head takes in the ring.
    ngx_uint_t messages; ///< How many messages had come when the timer began.
    uint64_t sent; ///< Bytes of the body that are in the ring.
    uint64_t room; ///< Bytes of the body that oas-agent takes. What is behind them stays where nginx has it.
    uint64_t cleared; ///< Bytes of the body that can go on.
    unsigned active:1; ///< The pass has begun, and no other engine has taken over.
    unsigned listed:1; ///< In the tree. The start was written, and the end of the session was not.
    unsigned queued:1; ///< In one of the queues.
    unsigned no_room:1; ///< It has found the ring full.
    unsigned went_on:1; ///< oas-agent has said "go on".
    unsigned heard_of_room:1; ///< It has said how much room there is, also if nothing has changed.
    unsigned ended:1; ///< The end is in the ring.
    unsigned waits:1; ///< The access phase waits for a verdict.
    unsigned decided:1; ///< This pass goes on, and the access phase calls the handler once more.
    unsigned had_session:1; ///< oas-agent has got the request, in this pass or in an earlier one.
    unsigned is_sent:1; ///< The same for the last pass alone.
    unsigned further:1; ///< A pass after such an earlier one.
    unsigned has_body:1;
    unsigned answer_due:1; ///< The next response header is replaced by the answer.
    unsigned is_answer:1; ///< The response header is the one of the answer.
    DeciderAnswer answer;
    DeciderBody body;
    BodyBlock *old_blocks; ///< Of earlier passes.
} Decision;

// ---------------------------------------------------------------- ngx_cp_decider.c

ngx_flag_t
ngx_cp_decider_is_final(const Decision *d);

///
/// @brief Finds what belongs to a main request. An internal redirect clears the contexts of the modules, but not this.
///
Decision *
ngx_cp_decider_find(ngx_http_request_t *r);

///
/// @brief Checks if a final state lets the request go on.
///
ngx_flag_t
ngx_cp_decider_is_passing(ngx_http_request_t *r, const Decision *d);

///
/// @brief Makes the filter of the response header give the answer, once the request is finalized with
/// NGX_HTTP_FORBIDDEN.
///
void
ngx_cp_decider_prepare_answer(ngx_http_request_t *r, Decision *d);

///
/// @brief Takes the verdicts that are there already. The connection can end by it.
///
void
ngx_cp_decider_read_now(void);

///
/// @brief Begins the time of a step from now on.
///
void
ngx_cp_decider_start_timer(Decision *d);

///
/// @brief Puts a body into the queue if something of it is left to write. It is written in an event of its own.
///
void
ngx_cp_decider_queue_body(Decision *d);

///
/// @brief Writes a piece of a body at once, if no other body waits and there is room.
/// @returns NGX_OK, or NGX_DECLINED if it was not written.
///
ngx_int_t
ngx_cp_decider_write_piece(const char *const *parts, const uint16_t *sizes, uint8_t count);

// ---------------------------------------------------------------- ngx_cp_decider_body.c

///
/// @brief Looks at the body at the begin of a pass.
/// @returns If a body follows, or is still there after an internal redirect.
///
ngx_flag_t
ngx_cp_decider_body_begin(Decision *d);

///
/// @brief Checks if a piece or the end is left to write.
///
ngx_flag_t
ngx_cp_decider_body_is_left(const Decision *d);

///
/// @brief Writes the next piece, or the end.
/// @param[in] has_room If a piece can be written now. The end does not need it.
/// @returns What the ring returns, and OBSERVER_TOO_LARGE if nginx has no more what it had stored.
///
ObserverResult
ngx_cp_decider_body_write(Decision *d, ObserverRing *ring, ngx_flag_t has_room);

///
/// @brief Checks if more of the body can wait here.
///
ngx_flag_t
ngx_cp_decider_body_has_room(const Decision *d);

///
/// @brief Gives the memory of the blocks back at the end of the request.
///
void
ngx_cp_decider_body_free(Decision *d);

///
/// @brief Checks if it is the turn of oas-agent: it has no room for bytes that are there, or nginx has stopped reading
/// because it clears nothing. It says again and again that a request waits for room, so the time of a step runs. This
/// timer also keeps a worker that has to end until its requests are done.
///
ngx_flag_t
ngx_cp_decider_body_is_full(const Decision *d);

///
/// @brief Checks if the filter has to be called because of what oas-agent has said.
///
ngx_flag_t
ngx_cp_decider_body_waits(const Decision *d);

#endif // __NGX_CP_DECIDER_INTERNAL_H__
