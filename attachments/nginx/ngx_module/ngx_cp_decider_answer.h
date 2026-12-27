// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_answer.h
/// @brief The answer of a request that does not pass: only a status, a page or a redirect.
#ifndef __NGX_CP_DECIDER_ANSWER_H__
#define __NGX_CP_DECIDER_ANSWER_H__

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "ngx_cp_decider_ring.h"

/// With only a status in it, the answer has nothing else. The texts lie in the memory of the request.
typedef struct {
    ngx_uint_t status, form, flags, retry_after;
    ngx_str_t id, title, body, location;
} DeciderAnswer;

///
/// @brief Copies the answer out of a verdict that blocks. Without memory for a text, the text is empty.
///
void
ngx_cp_decider_keep_answer(DeciderAnswer *answer, ngx_pool_t *pool, const DeciderVerdict *verdict);

///
/// @brief Sends the answer in place of the response that nginx is about to send. For the filter of the response header.
/// @returns What the last filter returns.
///
ngx_int_t
ngx_cp_decider_write_answer(ngx_http_request_t *r, const DeciderAnswer *answer);

#endif // __NGX_CP_DECIDER_ANSWER_H__
