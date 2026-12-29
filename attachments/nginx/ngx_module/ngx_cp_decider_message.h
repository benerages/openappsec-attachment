// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_message.h
/// @brief The messages about the head of a request.
#ifndef __NGX_CP_DECIDER_MESSAGE_H__
#define __NGX_CP_DECIDER_MESSAGE_H__

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "ngx_cp_observer_ring.h"

/// Where a head goes, and what the module knows about its session.
typedef struct {
    ObserverRing *ring; ///< NULL to write nothing and only count.
    ngx_uint_t *segments; ///< The segments of the messages are added here, if ring is NULL.
    const ngx_str_t *path; ///< The path whose policy holds. Only for a head.
    uint32_t session;
    ngx_flag_t further; ///< A pass after an internal redirect, and oas-agent had the request before.
    ngx_flag_t has_body;
} DeciderHead;

///
/// @brief Writes the start, the headers in packets and, without a body, the end.
/// @returns The result of the first message that was not written, or OBSERVER_WRITTEN.
///
ObserverResult
ngx_cp_decider_write_head(ngx_http_request_t *r, const DeciderHead *head);

///
/// @brief Writes the end of a request.
/// @param[in] bytes The length of the whole body.
///
ObserverResult
ngx_cp_decider_write_end(const DeciderHead *head, uint64_t bytes);

#endif // __NGX_CP_DECIDER_MESSAGE_H__
