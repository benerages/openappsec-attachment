// Copyright (C) 2022 Check Point Software Technologies Ltd. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// @file ngx_http_cp_attachment_module.h
#ifndef __NGX_HTTP_CP_ATTACHMENT_MODULE_H__
#define __NGX_HTTP_CP_ATTACHMENT_MODULE_H__

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

extern ngx_http_output_header_filter_pt ngx_http_next_response_header_filter; ///< NGINX response header filter.

extern ngx_http_request_body_filter_pt ngx_http_next_request_body_filter; ///< NGINX request body filter.
extern ngx_http_output_body_filter_pt ngx_http_next_response_body_filter; ///< NGINX output body filter.

extern ngx_module_t ngx_http_cp_attachment_module; ///< NGINX Module.

/// The values of waf_engine and waf_agent_down.
#define NGX_CP_ENGINE_CPP 0
#define NGX_CP_ENGINE_RUST 1
#define NGX_CP_AGENT_DOWN_PASS 0
#define NGX_CP_AGENT_DOWN_BLOCK 1

typedef struct {
    ngx_flag_t enable; ///< Flags if the configuration enabled.
    ngx_int_t num_of_workers; ///< Number of workers.
    ngx_uint_t current_loc_config_version; ///< NGINX configuration version.
    ngx_str_t waf_tag; ///< WAF tag value for the location block.
    ngx_flag_t async_mode; ///< Flags if async mode is enabled (default: true).
    ngx_flag_t observer; ///< Flags if copies of the requests go to oas-agent (default: false).
    ngx_str_t observer_socket; ///< Path of the socket of oas-agent, only in the main configuration.
    ngx_uint_t engine; ///< Which agent decides about the requests (default: NGX_CP_ENGINE_CPP).
    ngx_uint_t agent_down; ///< What happens without a verdict of oas-agent (default: NGX_CP_AGENT_DOWN_PASS).
    ngx_str_t engine_file; ///< The file with waf_engine, if the directive is in this place itself.
    ngx_uint_t engine_line; ///< Its line there, or 0 if the engine is inherited.
    ngx_flag_t uses_cpp; ///< A location has NGX_CP_ENGINE_CPP, only in the main configuration.
    ngx_flag_t uses_rust; ///< A location names NGX_CP_ENGINE_RUST, only in the main configuration.
    ngx_str_t agent_socket; ///< Path of the socket of the deciding oas-agent, only in the main configuration.
    ngx_msec_t agent_timeout; ///< The time that oas-agent has for a step, only in the main configuration.
} ngx_cp_attachment_conf_t;

///
/// @brief Returns if NGINX CP attachment is disabled.
/// @param[in] request NGINX request.
/// @returns ngx_int_t
///         - #0 attachment is enabled.
///         - #1 attachment is disabled.
///
ngx_int_t is_ngx_cp_attachment_disabled(ngx_http_request_t *request);

///
/// @brief Returns the saved number of workers value.
/// @returns ngx_uint_t returns number of workers.
///
ngx_uint_t get_saved_num_of_workers();

///
/// @brief Get the number of workers.
/// @param[in] request NGINX request.
/// @returns ngx_uint_t returns number of workers.
///
ngx_uint_t get_num_of_workers(ngx_http_request_t *request);

///
/// @brief Set module config.
/// @param[in] request NGINX request.
/// @param[in] new_state NGINX flag to set.
///
void ngx_cp_set_module_loc_conf(ngx_http_request_t *request, ngx_flag_t new_state);

///
/// @brief Check if async mode is enabled for a specific request.
/// @param[in] request NGINX request.
/// @returns ngx_int_t 1 if async mode is enabled, 0 if disabled.
///
ngx_int_t is_ngx_cp_async_mode_enabled_for_request(ngx_http_request_t *request);

///
/// @brief Called for each request that the C++ agent gets. The first one starts what the agent needs in this worker, if
/// no location uses the agent, and the request is for a server itself.
///
void ngx_cp_attachment_need_cpp(void);

#endif // __NGX_HTTP_CP_ATTACHMENT_MODULE_H__
