// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_observer.h
/// @brief Copies of the requests for oas-agent, a process that decides nothing and that nginx never waits for.
#ifndef __NGX_CP_OBSERVER_H__
#define __NGX_CP_OBSERVER_H__

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "nano_attachment_common.h"

/// @struct ngx_cp_observer_session
/// @brief What the observer knows about a session. All zero means that the session is not observed.
typedef struct {
    uint32_t connection; ///< Number of the connection to oas-agent at the start, 0 if there was none.
    unsigned observed:1; ///< The session is counted.
    unsigned started:1; ///< The start went to the C++ agent.
    unsigned lost:1; ///< A message did not fit into the ring, or was too large.
    unsigned answered:1; ///< The C++ agent has answered.
    unsigned ended:1; ///< The end of the request went to the C++ agent.
    unsigned waited:1; ///< Something could not be sent to the C++ agent at once.
    unsigned response:1; ///< Something about the response went to the C++ agent.
    unsigned internal:1; ///< The session belongs to a further pass after an internal redirect.
    unsigned blocked:1; ///< The last answer about the request blocks.
} ngx_cp_observer_session;

typedef struct ngx_http_cp_session_data ngx_http_cp_session_data;

///
/// @brief Starts the timer that connects to oas-agent. Never fails nginx.
/// @param[in] cycle NGINX cycle.
/// @param[in] socket_path Path of the socket. NULL or empty switches the observer off.
///
void ngx_cp_observer_init_worker(ngx_cycle_t *cycle, ngx_str_t *socket_path);

///
/// @brief Writes the counters for the last time and ends the connection.
///
void ngx_cp_observer_fini_worker(void);

///
/// @brief Begins to observe a session, if its location is observed.
/// @param[in] request NGINX request.
/// @param[in, out] session Session's data.
///
void ngx_cp_observer_begin(ngx_http_request_t *request, ngx_http_cp_session_data *session);

///
/// @brief Names the session that the next thread works for.
/// @param[in] session Session's data, or NULL.
///
void ngx_cp_observer_enter(ngx_http_cp_session_data *session);

///
/// @brief Copies a message that went to the C++ agent.
/// @param[in] session_id Session's Id.
/// @param[in] fragments The parts of the message.
/// @param[in] sizes The sizes of the parts.
/// @param[in] count Number of parts.
///
void ngx_cp_observer_send(uint32_t session_id, char **fragments, const uint16_t *sizes, uint8_t count);

///
/// @brief Notes that a message could not be sent to the C++ agent at once.
/// @param[in] session_id Session's Id.
///
void ngx_cp_observer_waited(uint32_t session_id);

///
/// @brief Notes that a message about a request is larger than the C++ agent can get. Nothing more is written about it.
/// @param[in] session_id Session's Id.
///
void ngx_cp_observer_refused(uint32_t session_id);

///
/// @brief Reports an answer of the C++ agent about a request.
/// @param[in] session_id Session's Id.
/// @param[in] verdict The verdict.
/// @param[in] wait_us The time that the module waited for it, in microseconds.
/// @param[in] uuid The id of the event.
/// @param[in] uuid_len The length of the id, 0 unless verdict is TRAFFIC_VERDICT_DROP.
///
void ngx_cp_observer_answer(
    uint32_t session_id,
    ServiceVerdict verdict,
    uint32_t wait_us,
    const char *uuid,
    size_t uuid_len
);

///
/// @brief Counts a request that the module does not send to the C++ agent at the time, if its location is observed.
/// @param[in] request NGINX request.
///
void ngx_cp_observer_transparent(ngx_http_request_t *request);

///
/// @brief Checks shared memory that oas-agent has sent, and maps it: its size cannot change, and all its pages are there.
/// @param[in] fd The descriptor. It stays open.
/// @param[in] bytes The size that is mapped.
/// @returns The memory, or NULL if anything is not as agreed.
///
void *ngx_cp_observer_map(int fd, size_t bytes);

#endif // __NGX_CP_OBSERVER_H__
