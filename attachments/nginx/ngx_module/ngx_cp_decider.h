// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider.h
/// @brief Requests that oas-agent decides about, in the locations with "waf_engine rust". nginx waits for the verdict
/// with events and timers, and the C++ agent has no part in it.
#ifndef __NGX_CP_DECIDER_H__
#define __NGX_CP_DECIDER_H__

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

///
/// @brief Connects to oas-agent, if a location uses it.
/// @param[in] cycle NGINX cycle.
///
void ngx_cp_decider_init_worker(ngx_cycle_t *cycle);

///
/// @brief Writes the counters for the last time and ends the connection.
///
void ngx_cp_decider_fini_worker(void);

///
/// @brief A handler of both rewrite phases, before the one of nginx for "rewrite". It keeps the path that the client has
/// sent, and the one that led to the location: the new one after an internal redirect and after "rewrite ... last", and
/// not the one that "rewrite ... break" makes for the server behind.
/// @param[in] r NGINX request, also a subrequest.
/// @returns ngx_int_t
///         - #NGX_DECLINED the request goes on.
///         - #NGX_HTTP_INTERNAL_SERVER_ERROR
///
ngx_int_t ngx_cp_decider_keep_path(ngx_http_request_t *r);

///
/// @brief The access phase of a location with "waf_engine rust": sends the head and waits for the verdict.
/// @param[in] r The main request.
/// @returns ngx_int_t
///         - #NGX_DECLINED the request goes on.
///         - #NGX_AGAIN the verdict is still missing, this handler is called again later.
///         - #NGX_DONE the request has its answer.
///         - #NGX_HTTP_INTERNAL_SERVER_ERROR
///
ngx_int_t ngx_cp_decider_handler(ngx_http_request_t *r);

///
/// @brief Ends the session of a request that an internal redirect has brought to a location with another engine.
/// @param[in] r The main request.
///
void ngx_cp_decider_release(ngx_http_request_t *r);

///
/// @brief Checks if oas-agent decides about the request. Then no other hook of the module does anything with it.
/// @param[in] r NGINX request, also a subrequest.
///
ngx_flag_t ngx_cp_decider_owns(ngx_http_request_t *r);

///
/// @brief The filter of the request body. Until there is a verdict, it keeps the end of the body, and without
/// proxy_request_buffering also the bytes that oas-agent has not cleared.
/// @param[in] r A main request for that ngx_cp_decider_owns is true.
/// @param[in] in New buffers, or NULL.
/// @returns ngx_int_t
///         - #NGX_OK
///         - #NGX_HTTP_FORBIDDEN the request ends with the answer of this module, which its header filter makes.
///         - Another status of an error.
///
ngx_int_t ngx_cp_decider_body_filter(ngx_http_request_t *r, ngx_chain_t *in);

///
/// @brief The filter of the response header. Makes the answer if one of this module is due.
/// @param[in] r A request for that ngx_cp_decider_owns is true.
/// @returns What the next filter returns.
///
ngx_int_t ngx_cp_decider_header_filter(ngx_http_request_t *r);

///
/// @brief Checks if the response header of the request is the one of an answer of this module.
/// @param[in] r NGINX request, also a subrequest.
///
ngx_flag_t ngx_cp_decider_is_answer(ngx_http_request_t *r);

#endif // __NGX_CP_DECIDER_H__
