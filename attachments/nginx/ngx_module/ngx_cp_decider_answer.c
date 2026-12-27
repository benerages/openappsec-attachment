// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_answer.c
#include "ngx_cp_decider_answer.h"

#include "ngx_cp_decider.h"
#include "ngx_cp_decider_page.h"
#include "ngx_http_cp_attachment_module.h"

/// @brief Copies a text of a verdict into the memory of the request.
static ngx_str_t
keep_text(ngx_pool_t *pool, const void *text, size_t length)
{
    ngx_str_t source = { length, (u_char *)(uintptr_t)text };
    ngx_str_t copy = ngx_null_string;

    if (length > 0) copy.data = ngx_pstrdup(pool, &source);
    if (copy.data != NULL) copy.len = length;
    return copy;
}

void
ngx_cp_decider_keep_answer(DeciderAnswer *answer, ngx_pool_t *pool, const DeciderVerdict *verdict)
{
    // A status below 200 is no final answer
    answer->status = verdict->status >= NGX_HTTP_OK ? verdict->status : NGX_HTTP_FORBIDDEN;
    answer->form = verdict->form;
    answer->flags = verdict->flags;
    answer->retry_after = verdict->retry_after;
    answer->id = keep_text(pool, verdict->id, sizeof(verdict->id));
    answer->title = keep_text(pool, verdict->title, verdict->title_len);
    answer->body = keep_text(pool, verdict->body, verdict->body_len);
    answer->location = keep_text(pool, verdict->location, verdict->location_len);
}

static ngx_int_t
add_header(ngx_http_request_t *r, const char *name, const ngx_str_t *value)
{
    ngx_table_elt_t *header = ngx_list_push(&r->headers_out.headers);

    if (header == NULL) return NGX_ERROR;
    ngx_memzero(header, sizeof(*header));
    header->hash = 1;
    header->key.data = (u_char *)(uintptr_t)name;
    header->key.len = ngx_strlen(name);
    header->value = *value;
    return NGX_OK;
}

/// @brief Adds the address of a redirect, with the id if the verdict says so. An address that is not usable is left out.
static ngx_int_t
add_location(ngx_http_request_t *r, const DeciderAnswer *answer)
{
    static const char name[] = "event-id=";
    const ngx_str_t *location = &answer->location;
    ngx_str_t value;
    size_t before;
    size_t i;
    u_char *at;

    if (location->len == 0) return NGX_OK;
    for (i = 0; i < location->len; i++) {
        if (location->data[i] < 0x20 || location->data[i] == 0x7F) return NGX_OK;
    }
    if (!(answer->flags & DECIDER_FLAG_ID_IN_LOCATION)) return add_header(r, "Location", location);

    for (before = 0; before < location->len && location->data[before] != '#'; before++) continue;
    value.data = ngx_pnalloc(r->pool, location->len + sizeof(name) + answer->id.len);
    if (value.data == NULL) return NGX_ERROR;
    at = ngx_cpymem(value.data, location->data, before);
    *at++ = ngx_strlchr(location->data, location->data + before, '?') != NULL ? '&' : '?';
    at = ngx_cpymem(at, name, sizeof(name) - 1);
    at = ngx_cpymem(at, answer->id.data, answer->id.len);
    at = ngx_cpymem(at, location->data + before, location->len - before);
    value.len = (size_t)(at - value.data);
    return add_header(r, "Location", &value);
}

/// @brief Makes the page of the answer in the memory of the request.
static ngx_buf_t *
make_page(ngx_http_request_t *r, const DeciderAnswer *answer)
{
    static const ngx_str_t accept_language = ngx_string("Accept-Language");
    DeciderPage page = {
        .title = answer->title.data, .title_len = answer->title.len,
        .body = answer->body.data, .body_len = answer->body.len,
        .id = answer->id.data, .id_len = answer->id.len,
        .now = ngx_time()
    };
    DeciderLanguage language = { 0, 0 };
    const ngx_list_part_t *part;
    const ngx_table_elt_t *header;
    ngx_buf_t *buffer;
    ngx_uint_t i;
    size_t length;

    for (part = &r->headers_in.headers.part; part != NULL; part = part->next) {
        for (header = part->elts, i = 0; i < part->nelts; i++) {
            if (header[i].key.len == accept_language.len &&
                ngx_strncasecmp(header[i].key.data, accept_language.data, accept_language.len) == 0) {
                ngx_cp_decider_language(header[i].value.data, header[i].value.len, &language);
            }
        }
    }
    page.german = language.german;

    length = ngx_cp_decider_page(NULL, 0, &page);
    buffer = ngx_create_temp_buf(r->pool, length);
    if (buffer == NULL) return NULL;
    buffer->last += ngx_cp_decider_page(buffer->pos, length, &page);
    buffer->last_buf = 1;
    buffer->last_in_chain = 1;
    return buffer;
}

/// @brief Sets status and headers of the answer.
static ngx_int_t
set_headers(ngx_http_request_t *r, const DeciderAnswer *answer, const ngx_buf_t *page)
{
    ngx_str_t seconds;

    ngx_http_clean_header(r);
    r->err_status = 0; // the log has the status of the answer
    r->headers_out.status = answer->status;
    r->headers_out.status_line.len = 0;
    r->headers_out.content_length_n = page != NULL ? ngx_buf_size(page) : 0;
    if (page != NULL) {
        ngx_str_set(&r->headers_out.content_type, "text/html; charset=utf-8");
        r->headers_out.content_type_len = sizeof("text/html") - 1;
    }
    if (answer->form == DECIDER_FORM_REDIRECT && add_location(r, answer) != NGX_OK) return NGX_ERROR;
    if ((answer->flags & DECIDER_FLAG_ID_HEADER) && answer->id.len > 0 &&
        add_header(r, "X-Event-ID", &answer->id) != NGX_OK) {
        return NGX_ERROR;
    }
    if (answer->retry_after != 0) {
        seconds.data = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
        if (seconds.data == NULL) return NGX_ERROR;
        seconds.len = (size_t)(ngx_sprintf(seconds.data, "%ui", answer->retry_after) - seconds.data);
        if (add_header(r, "Retry-After", &seconds) != NGX_OK) return NGX_ERROR;
    }
    return NGX_OK;
}

ngx_int_t
ngx_cp_decider_write_answer(ngx_http_request_t *r, const DeciderAnswer *answer)
{
    ngx_buf_t *page = NULL;
    ngx_chain_t out;
    ngx_int_t rc;

    if (answer->form == DECIDER_FORM_PAGE) {
        page = make_page(r, answer);
        if (page == NULL) return NGX_ERROR;
    }
    if (set_headers(r, answer, page) != NGX_OK) return NGX_ERROR;
    rc = ngx_http_next_response_header_filter(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) return rc;

    if (page != NULL) {
        out.buf = page;
        out.next = NULL;
        rc = ngx_http_output_filter(r, &out);
    } else {
        rc = ngx_http_send_special(r, NGX_HTTP_LAST);
    }
    r->header_only = 1; // the caller in nginx sends no page of its own
    return rc;
}

// ---------------------------------------------------------------- no storing

static ngx_http_output_header_filter_pt next_header_filter;

/// @brief Checks if a header says how long an answer can be stored, or if a stored one is still valid.
static ngx_flag_t
is_about_storing(const ngx_str_t *name)
{
    static const ngx_str_t names[] = {
        ngx_string("Cache-Control"), ngx_string("Expires"), ngx_string("ETag"), ngx_string("Last-Modified")
    };
    ngx_uint_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (name->len == names[i].len && ngx_strncasecmp(name->data, names[i].data, name->len) == 0) return 1;
    }
    return 0;
}

/// @brief The filter of the response header behind the one for expires and add_header. An answer of this module is never
/// stored, whatever its location says. Other headers of the location stay.
static ngx_int_t
no_store_filter(ngx_http_request_t *r)
{
    static const ngx_str_t no_store = ngx_string("no-store");
    ngx_list_part_t *part;
    ngx_table_elt_t *header;
    ngx_uint_t i;

    if (!ngx_cp_decider_is_answer(r)) return next_header_filter(r);
    for (part = &r->headers_out.headers.part; part != NULL; part = part->next) {
        for (header = part->elts, i = 0; i < part->nelts; i++) {
            if (is_about_storing(&header[i].key)) header[i].hash = 0; // nginx leaves it out
        }
    }
    r->headers_out.cache_control = NULL;
    r->headers_out.expires = NULL;
    r->headers_out.etag = NULL;
    r->headers_out.last_modified = NULL;
    r->headers_out.last_modified_time = -1;
    if (add_header(r, "Cache-Control", &no_store) != NGX_OK) return NGX_ERROR;
    return next_header_filter(r);
}

static ngx_int_t
init_no_store_filter(ngx_conf_t *cf)
{
    (void)cf;
    next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = no_store_filter;
    return NGX_OK;
}

static ngx_http_module_t no_store_context = { .postconfiguration = init_no_store_filter };

/// It has a module of its own, because nginx gives each module one place among the filters. See ngx_modules.c.
ngx_module_t ngx_http_cp_no_store_filter_module = {
    NGX_MODULE_V1,
    &no_store_context,
    NULL,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};
