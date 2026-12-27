// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_message.c
#include "ngx_cp_decider_message.h"

#include <string.h>

#include "ngx_http_cp_attachment_module.h"

#define KIND_HEADERS 1
#define KIND_END 0x8004
#define KIND_START 0x8005

#define START_FURTHER 1
#define START_HAS_BODY 2

#define SEGMENT_BYTES 4096
#define HEADERS_IN_PACKET 10
#define PACKET_BYTES (32 * 1024)

/// A message in parts. Its numbers and lengths stay here until it is written.
typedef struct {
    const char *parts[4 * HEADERS_IN_PACKET + 4];
    uint16_t sizes[4 * HEADERS_IN_PACKET + 4];
    uint16_t lengths[2 * HEADERS_IN_PACKET + 2];
    unsigned char start[8];
    uint8_t count, length_count;
    size_t bytes;
} Message;

static void
add_bytes(Message *message, const void *bytes, size_t length)
{
    message->parts[message->count] = bytes;
    message->sizes[message->count++] = (uint16_t)length;
    message->bytes += length;
}

static void
begin_message(Message *message, uint16_t kind, uint32_t session, uint8_t first, uint8_t second, size_t marks)
{
    message->count = 0;
    message->length_count = 0;
    message->bytes = 0;
    memcpy(message->start, &kind, 2);
    memcpy(message->start + 2, &session, 4);
    message->start[6] = first;
    message->start[7] = second;
    add_bytes(message, message->start, 6 + marks);
}

static void
add_number(Message *message, uint16_t number)
{
    message->lengths[message->length_count] = number;
    add_bytes(message, &message->lengths[message->length_count++], sizeof(uint16_t));
}

static void
add_text(Message *message, const void *text, size_t length)
{
    add_number(message, (uint16_t)length);
    add_bytes(message, text, length);
}

/// @brief Writes a message, or only adds its segments to the count.
static ObserverResult
write_message(const Message *message, const DeciderHead *head)
{
    if (head->ring != NULL) return observer_ring_write(head->ring, message->parts, message->sizes, message->count);
    *head->segments += (message->bytes + SEGMENT_BYTES - 1) / SEGMENT_BYTES;
    return message->bytes <= OBSERVER_MAX_RECORD ? OBSERVER_WRITTEN : OBSERVER_TOO_LARGE;
}

/// @brief Adds the address and the port of one side of the connection. A socket with a path has neither.
static void
add_address(Message *message, struct sockaddr *from, socklen_t length, u_char text[NGX_SOCKADDR_STRLEN])
{
    if (from == NULL || (from->sa_family != AF_INET && from->sa_family != AF_INET6)) {
        add_text(message, "", 0);
        add_number(message, 0);
        return;
    }
    add_text(message, text, ngx_sock_ntop(from, length, text, NGX_SOCKADDR_STRLEN, 0));
    add_number(message, ngx_inet_get_port(from));
}

/// @brief Gives the path of the client as nginx has decoded and cleaned it, before any rewrite.
/// @returns NGX_OK or NGX_ERROR.
static ngx_int_t
get_path(ngx_http_request_t *r, ngx_str_t *path)
{
    ngx_http_core_srv_conf_t *conf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);
    ngx_http_request_t copy;

    *path = r->uri.len != 0 ? r->uri : r->unparsed_uri;
    if (r->valid_unparsed_uri || r->unparsed_uri.len == 0) return NGX_OK;

    // nginx has changed its own path, so its parser reads the address once more. It writes only to the copy.
    copy = *r;
    copy.uri_start = r->unparsed_uri.data;
    copy.uri_end = r->unparsed_uri.data + r->unparsed_uri.len;
    copy.uri_ext = copy.args_start = NULL;
    copy.uri.len = r->unparsed_uri.len + 1;
    copy.uri.data = ngx_pnalloc(r->pool, copy.uri.len);
    if (copy.uri.data == NULL || ngx_http_parse_complex_uri(&copy, conf->merge_slashes) != NGX_OK) return NGX_ERROR;
    *path = copy.uri;
    return NGX_OK;
}

static ObserverResult
write_start(ngx_http_request_t *r, const DeciderHead *head)
{
    static ngx_str_t host_name = ngx_string("host");
    static ngx_str_t empty = ngx_string("");
    ngx_cp_attachment_conf_t *conf = ngx_http_get_module_loc_conf(r, ngx_http_cp_attachment_module);
    const ngx_connection_t *c = r->connection;
    const ngx_str_t *host = r->headers_in.host != NULL ? &r->headers_in.host->value : &empty;
    ngx_http_variable_value_t *parsed_host;
    u_char listening[NGX_SOCKADDR_STRLEN];
    u_char client[NGX_SOCKADDR_STRLEN];
    uint8_t flags = 0;
    Message message;
    ngx_str_t path;

    if (get_path(r, &path) != NGX_OK) return OBSERVER_TOO_LARGE;
    if (head->further) flags |= START_FURTHER;
    if (head->has_body) flags |= START_HAS_BODY;
    begin_message(&message, KIND_START, head->session, flags, 0, 1);
    add_text(&message, r->http_protocol.data, r->http_protocol.len);
    add_text(&message, r->method_name.data, r->method_name.len);
    add_text(&message, host->data, host->len);
    add_address(&message, c->local_sockaddr, c->local_socklen, listening);
    add_text(&message, r->unparsed_uri.data, r->unparsed_uri.len);
    add_address(&message, c->sockaddr, c->socklen, client);
    parsed_host = ngx_http_get_variable(r, &host_name, ngx_hash_key(host_name.data, host_name.len));
    if (parsed_host != NULL && !parsed_host->not_found && parsed_host->len != 0) {
        add_text(&message, parsed_host->data, parsed_host->len);
    } else {
        add_text(&message, host->data, host->len);
    }
    add_text(&message, path.data, path.len);
    add_text(&message, conf->waf_tag.data, conf->waf_tag.len);
    return write_message(&message, head);
}

/// @brief Writes the headers in packets. The last packet always comes, also without a header.
static ObserverResult
write_headers(ngx_http_request_t *r, const DeciderHead *head)
{
    ngx_list_part_t *part;
    ngx_table_elt_t *header;
    ngx_uint_t number = 0;
    ngx_uint_t in_packet = 0;
    ngx_uint_t i;
    ObserverResult result;
    Message message;

    begin_message(&message, KIND_HEADERS, head->session, 0, 0, 2);
    for (part = &r->headers_in.headers.part; part != NULL; part = part->next) {
        for (header = part->elts, i = 0; i < part->nelts; i++, number++) {
            size_t length = 4 + header[i].key.len + header[i].value.len;

            if (in_packet == HEADERS_IN_PACKET || (in_packet > 0 && message.bytes + length > PACKET_BYTES)) {
                result = write_message(&message, head);
                if (result != OBSERVER_WRITTEN) return result;
                begin_message(&message, KIND_HEADERS, head->session, 0, (uint8_t)number, 2);
                in_packet = 0;
            }
            add_text(&message, header[i].key.data, header[i].key.len);
            add_text(&message, header[i].value.data, header[i].value.len);
            in_packet++;
        }
    }
    message.start[6] = 1;
    return write_message(&message, head);
}

ObserverResult
ngx_cp_decider_write_end(const DeciderHead *head, uint64_t bytes)
{
    Message message;

    begin_message(&message, KIND_END, head->session, 0, 0, 0);
    add_bytes(&message, &bytes, sizeof(bytes));
    return write_message(&message, head);
}

ObserverResult
ngx_cp_decider_write_head(ngx_http_request_t *r, const DeciderHead *head)
{
    ObserverResult result = write_start(r, head);

    if (result == OBSERVER_WRITTEN) result = write_headers(r, head);
    if (result == OBSERVER_WRITTEN && !head->has_body) result = ngx_cp_decider_write_end(head, 0);
    return result;
}
