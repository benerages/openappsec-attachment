// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_body.c
/// The filter of the request body. nginx reads and stores a body as always. Until there is a verdict, the mark of its end
/// waits here, and if nginx does not collect the body, also the bytes that oas-agent has not cleared.
#include "ngx_cp_decider.h"
#include "ngx_cp_decider_internal.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "ngx_cp_decider_message.h"
#include "ngx_http_cp_attachment_module.h"

#define KIND_BODY 2

#define PIECE_BYTES 32760 ///< With the 8 bytes in front, it fills exactly 8 segments.
#define PIECE_PARTS 128
#define BLOCK_BYTES (32 * 1024 - sizeof(void *)) ///< With the pointer in front, a block fills its pages.
#define MAX_SPARE 128 ///< So many free blocks of a worker wait for the next bytes, whatever request they come from.
#define MAX_BUSY (64 * 1024) ///< Bytes on the way to the server. With more of them, nginx stops reading.
#define MAX_UNCLEARED (16 * 1024 * 1024 + 256 * 1024) ///< The highest limit of a policy, and some room.
#define MAX_UNSENT (256 * 1024) ///< Bytes for which the ring had no room. With more of them, nginx stops reading.
#define KEPT_BACK 1024 ///< With a known length, the server never has all bytes before the verdict.

#define OWN_TAG ((ngx_buf_tag_t)&ngx_cp_decider_body_filter)

/// Each has pages of its own, so that these go back to the system at once, whatever else the worker has in its memory.
struct BodyBlock {
    BodyBlock *next;
    u_char bytes[BLOCK_BYTES];
};

static BodyBlock *spare;
static ngx_uint_t spare_count;

static BodyBlock *
take_block(ngx_log_t *log)
{
    BodyBlock *block = spare;

    if (block == NULL) {
        block = mmap(NULL, sizeof(BodyBlock), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (block != MAP_FAILED) return block;
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno, "there is no memory for a body");
        return NULL;
    }
    spare = block->next;
    spare_count--;
    return block;
}

static void
give_block_back(BodyBlock *block)
{
    if (spare_count == MAX_SPARE) {
        munmap(block, sizeof(BodyBlock));
        return;
    }
    block->next = spare;
    spare = block;
    spare_count++;
}

/// A piece in parts, with the start of its message as the first one.
typedef struct {
    unsigned char start[8];
    const char *parts[PIECE_PARTS];
    uint16_t sizes[PIECE_PARTS];
    uint8_t count;
    size_t bytes; ///< Without the start.
    size_t most; ///< The bytes do not get more.
} Piece;

static void
begin_piece(Piece *piece, const Decision *d)
{
    uint16_t kind = KIND_BODY;

    ngx_memzero(piece->start, sizeof(piece->start));
    memcpy(piece->start, &kind, 2);
    memcpy(piece->start + 2, &d->session, 4);
    piece->parts[0] = (const char *)piece->start;
    piece->sizes[0] = sizeof(piece->start);
    piece->count = 1;
    piece->bytes = 0;
    piece->most = (size_t)ngx_min(PIECE_BYTES, d->room - d->sent);
}

/// @brief Adds as many bytes as fit into the piece.
/// @returns How many it has taken.
static size_t
add_part(Piece *piece, const u_char *bytes, size_t length)
{
    length = ngx_min(length, piece->most - piece->bytes);
    if (length == 0 || piece->count == PIECE_PARTS) return 0;
    piece->parts[piece->count] = (const char *)bytes;
    piece->sizes[piece->count++] = (uint16_t)length;
    piece->bytes += length;
    return length;
}

/// @brief Adds the bytes of buffers in memory, until the piece is full.
static void
add_buffers(Piece *piece, const ngx_chain_t *chain, size_t offset)
{
    for (; chain != NULL && ngx_buf_in_memory(chain->buf); chain = chain->next, offset = 0) {
        size_t length = chain->buf->last - chain->buf->pos - offset;

        if (length > 0 && add_part(piece, chain->buf->pos + offset, length) < length) return;
    }
}

/// @brief Takes the piece from a file. The position of nginx in the file stays as it is.
static void
add_file(Piece *piece, ngx_fd_t fd, off_t at, off_t length)
{
    static u_char bytes[PIECE_BYTES];
    ssize_t got;

    if (fd == NGX_INVALID_FILE) return;
    do {
        got = pread(fd, bytes, (size_t)ngx_min(length, (off_t)piece->most), at);
    } while (got < 0 && errno == EINTR);
    if (got > 0) add_part(piece, bytes, (size_t)got);
}

/// @brief Takes the piece from where nginx has the body: the first bytes in the file, and the others in memory.
static void
add_stored(Piece *piece, Decision *d)
{
    const ngx_http_request_body_t *rb = d->request->request_body;
    DeciderBody *body = &d->body;
    uint64_t in_file = 0;
    const ngx_buf_t *buf;
    uint64_t offset;

    // A body of an earlier pass is only what is in the chain, because nginx gives only that on
    if (body->mode == BODY_STORED && rb->temp_file != NULL) in_file = (uint64_t)rb->temp_file->file.offset;
    if (d->sent < in_file) {
        add_file(piece, rb->temp_file->file.fd, (off_t)d->sent, (off_t)(in_file - d->sent));
        return;
    }
    // A long chain is not read from its start each time
    if (body->head != rb->bufs || body->head_at != in_file || body->place_at > d->sent) {
        body->head = body->place = rb->bufs;
        body->head_at = body->place_at = in_file;
    }
    if (body->place == NULL) return;
    while (body->place->next != NULL && body->place_at + (uint64_t)ngx_buf_size(body->place->buf) <= d->sent) {
        body->place_at += (uint64_t)ngx_buf_size(body->place->buf);
        body->place = body->place->next;
    }
    buf = body->place->buf;
    offset = d->sent - body->place_at;
    if (offset >= (uint64_t)ngx_buf_size(buf)) return;
    if (ngx_buf_in_memory(buf)) {
        add_buffers(piece, body->place, (size_t)offset);
    } else {
        add_file(piece, buf->file->fd, buf->file_pos + (off_t)offset, ngx_buf_size(buf) - (off_t)offset);
    }
}

/// @brief Finds the block with this position. It is there if nothing before it was given back.
static BodyBlock *
find_block(const DeciderBody *body, uint64_t at)
{
    BodyBlock *block = body->first;
    uint64_t begin = body->first_at;

    for (; block != NULL && at >= begin + BLOCK_BYTES; block = block->next) begin += BLOCK_BYTES;
    return block;
}

static size_t
offset_in_block(const DeciderBody *body, uint64_t at)
{
    return (size_t)((at - body->first_at) % BLOCK_BYTES);
}

/// @brief Takes the piece from the blocks.
static void
add_blocks(Piece *piece, const Decision *d)
{
    BodyBlock *block = find_block(&d->body, d->sent);
    size_t offset = offset_in_block(&d->body, d->sent);
    uint64_t left = d->body.arrived - d->sent;

    for (; block != NULL && left > 0; block = block->next, offset = 0) {
        size_t taken = add_part(piece, block->bytes + offset, (size_t)ngx_min(left, BLOCK_BYTES - offset));

        if (taken == 0) return;
        left -= taken;
    }
}

ngx_flag_t
ngx_cp_decider_body_is_left(const Decision *d)
{
    const DeciderBody *body = &d->body;

    if (d->state != STATE_BODY) return 0;
    return d->sent < body->arrived ? d->sent < d->room : body->end_seen && body->unread == NULL;
}

ObserverResult
ngx_cp_decider_body_write(Decision *d, ObserverRing *ring, ngx_flag_t has_room)
{
    DeciderHead head = { ring, NULL, NULL, 0, d->session, d->further, d->has_body };
    ObserverResult result;
    Piece piece;

    if (d->sent == d->body.arrived) {
        result = ngx_cp_decider_write_end(&head, d->sent);
        if (result == OBSERVER_WRITTEN) {
            d->state = STATE_END;
            d->ended = 1;
        }
        return result;
    }
    if (!has_room) return OBSERVER_FULL;
    begin_piece(&piece, d);
    if (d->body.mode == BODY_FLOWS) add_blocks(&piece, d); else add_stored(&piece, d);
    if (piece.bytes == 0) return OBSERVER_TOO_LARGE;
    result = observer_ring_write(ring, piece.parts, piece.sizes, piece.count);
    if (result == OBSERVER_WRITTEN) d->sent += piece.bytes;
    return result;
}

static void
free_list(BodyBlock *block)
{
    BodyBlock *next;

    for (; block != NULL; block = next) {
        next = block->next;
        give_block_back(block);
    }
}

void
ngx_cp_decider_body_free(Decision *d)
{
    free_list(d->body.first);
    free_list(d->old_blocks);
    d->body.first = d->old_blocks = NULL;
}

/// @brief Checks if the client has announced a body.
static ngx_flag_t
is_announced(const ngx_http_request_t *r)
{
    return r->headers_in.chunked || r->headers_in.content_length_n > 0;
}

ngx_flag_t
ngx_cp_decider_body_begin(Decision *d)
{
    const ngx_http_request_t *r = d->request;
    DeciderBody *body = &d->body;
    const ngx_chain_t *link;

    // What an earlier pass still has can be in the buffers that nginx gives on now
    if (body->first != NULL) {
        body->last->next = d->old_blocks;
        d->old_blocks = body->first;
    }
    ngx_memzero(body, sizeof(*body));
    body->length = r->headers_in.chunked ? -1 : r->headers_in.content_length_n;
    if (r->request_body == NULL) {
#if (NGX_HTTP_V2)
        if (r->stream != NULL && r->stream->skip_data) return 0; // the mark of HTTP/2 for a body that is dropped
#endif
        return !r->discard_body && is_announced(r);
    }
    // nginx does not read a body twice. What it still has goes to the server, all or a part of it.
    for (link = r->request_body->bufs; link != NULL; link = link->next) body->arrived += (uint64_t)ngx_buf_size(link->buf);
    if (body->arrived == 0) return 0;
    body->mode = BODY_KEPT;
    body->end_seen = 1;
    return 1;
}

ngx_flag_t
ngx_cp_decider_body_is_full(const Decision *d)
{
    if (d->state != STATE_BODY) return 0;
    if (d->sent < d->body.arrived && d->sent >= d->room) return 1;
    return d->body.unread != NULL && d->body.arrived - d->cleared >= MAX_UNCLEARED;
}

ngx_flag_t
ngx_cp_decider_body_has_room(const Decision *d)
{
    return d->body.arrived - d->cleared < MAX_UNCLEARED && d->body.arrived - d->sent < MAX_UNSENT;
}

/// @brief How much can go to the server without a verdict.
static uint64_t
allowed_bytes(const Decision *d)
{
    uint64_t length = (uint64_t)d->body.length;

    if (d->body.length < 0) return d->cleared;
    return length <= KEPT_BACK ? 0 : ngx_min(d->cleared, length - KEPT_BACK);
}

ngx_flag_t
ngx_cp_decider_body_waits(const Decision *d)
{
    const DeciderBody *body = &d->body;
    ngx_flag_t has_bytes = body->unread != NULL || (body->mode == BODY_FLOWS && body->passed < body->arrived);

    if (!body->is_reading || body->end_passed) return 0;
    if (d->state == STATE_PASS) return has_bytes || body->end_seen;
    if (ngx_cp_decider_is_final(d)) return 1;
    return body->unread != NULL || (body->mode == BODY_FLOWS && allowed_bytes(d) > body->passed);
}

// ---------------------------------------------------------------- the filter

/// @brief Takes the links of new buffers into the own chain, and the mark of the end away from its buffer.
static ngx_int_t
take_buffers(ngx_http_request_t *r, DeciderBody *body, ngx_chain_t *in)
{
    ngx_chain_t **last = &body->unread;
    ngx_chain_t *link;

    while (*last != NULL) last = &(*last)->next;
    for (; in != NULL; in = in->next) {
        if (in->buf->last_buf) {
            in->buf->last_buf = 0;
            body->end_seen = 1;
        }
        // A buffer without anything does not go on
        if (ngx_buf_size(in->buf) == 0) continue;
        link = ngx_alloc_chain_link(r->pool);
        if (link == NULL) return NGX_ERROR;
        link->buf = in->buf;
        link->next = NULL;
        *last = link;
        last = &link->next;
    }
    return NGX_OK;
}

/// @brief Writes new buffers to oas-agent before nginx stores them, as far as there is room.
static void
send_new(Decision *d)
{
    const ngx_chain_t *link = d->body.unread;
    size_t offset = 0;
    size_t taken;
    Piece piece;

    if (d->queued || d->sent != d->body.arrived) return;
    while (link != NULL && d->state == STATE_BODY && d->sent < d->room) {
        begin_piece(&piece, d);
        add_buffers(&piece, link, offset);
        if (piece.bytes == 0 || ngx_cp_decider_write_piece(piece.parts, piece.sizes, piece.count) != NGX_OK) return;
        d->sent += piece.bytes;
        for (taken = piece.bytes + offset; link != NULL && taken >= (size_t)ngx_buf_size(link->buf); link = link->next) {
            taken -= (size_t)ngx_buf_size(link->buf);
        }
        offset = taken;
    }
}

/// @brief Copies a buffer of nginx into blocks. nginx takes it back then, and goes on reading.
static ngx_int_t
copy_buffer(ngx_http_request_t *r, DeciderBody *body, ngx_buf_t *buf)
{
    while (buf->pos < buf->last) {
        size_t offset = offset_in_block(body, body->arrived);
        size_t length;

        if (offset == 0) {
            BodyBlock *block = take_block(r->connection->log);

            if (block == NULL) return NGX_ERROR;
            block->next = NULL;
            if (body->first == NULL) body->first = block; else body->last->next = block;
            body->last = block;
        }
        length = ngx_min((size_t)(buf->last - buf->pos), BLOCK_BYTES - offset);
        memcpy(body->last->bytes + offset, buf->pos, length);
        buf->pos += length;
        body->arrived += length;
    }
    return NGX_OK;
}

/// @brief How much waits for the server. Bytes in a frame can be missing here, at most those of one buffer.
static uint64_t
count_busy(const DeciderBody *body)
{
    const ngx_chain_t *link;
    uint64_t bytes = 0;

    // After a pass, buffers of nginx can be between the own ones
    for (link = body->busy; link != NULL; link = link->next) {
        if (link->buf->tag == OWN_TAG) bytes += (uint64_t)ngx_buf_size(link->buf);
    }
    return bytes;
}

/// @brief Finds the position from which on nginx can still read the blocks. The filters for HTTP/2 move the begin of what is
/// left in a buffer when they make a frame of it, and the frame waits for the connection then. A buffer is only empty
/// when nginx has sent all of its frames, in their order. So the first one that is not empty counts from its start.
static uint64_t
begin_of_busy(const DeciderBody *body)
{
    const ngx_chain_t *link;
    uint64_t bytes = 0;

    for (link = body->busy; link != NULL; link = link->next) {
        if (link->buf->tag == OWN_TAG) bytes += (uint64_t)(link->buf->end - link->buf->start);
    }
    return body->passed - bytes;
}

/// @brief Takes back the blocks that both the server and oas-agent have got.
static void
free_blocks(Decision *d)
{
    DeciderBody *body = &d->body;
    uint64_t gone = begin_of_busy(body);
    BodyBlock *block;

    if (!ngx_cp_decider_is_final(d)) gone = ngx_min(gone, d->sent);
    while ((block = body->first) != NULL && body->first_at + BLOCK_BYTES <= gone) {
        body->first = block->next;
        body->first_at += BLOCK_BYTES;
        give_block_back(block);
    }
}

static ngx_buf_t *
add_own_buffer(ngx_http_request_t *r, DeciderBody *body, ngx_chain_t ***last)
{
    ngx_chain_t *link = ngx_chain_get_free_buf(r->pool, &body->free);

    if (link == NULL) return NULL;
    ngx_memzero(link->buf, sizeof(ngx_buf_t));
    link->buf->tag = OWN_TAG;
    link->next = NULL;
    **last = link;
    *last = &link->next;
    return link->buf;
}

/// @brief Adds buffers for the bytes of the blocks up to this position.
static ngx_int_t
give_blocks(ngx_http_request_t *r, DeciderBody *body, uint64_t to, ngx_chain_t ***last)
{
    BodyBlock *block = find_block(body, body->passed);

    for (; body->passed < to; block = block->next) {
        size_t offset = offset_in_block(body, body->passed);
        size_t length = (size_t)ngx_min(to - body->passed, BLOCK_BYTES - offset);
        ngx_buf_t *buf = add_own_buffer(r, body, last);

        if (buf == NULL) return NGX_ERROR;
        buf->temporary = 1;
        buf->flush = 1;
        buf->start = buf->pos = block->bytes + offset;
        buf->end = buf->last = buf->pos + length;
        body->passed += length;
    }
    return NGX_OK;
}

/// @brief Gives everything on that is still here, and the end.
static ngx_int_t
give_all(ngx_http_request_t *r, DeciderBody *body, ngx_chain_t **out)
{
    ngx_chain_t **last = out;
    ngx_buf_t *buf;

    if (body->mode == BODY_FLOWS && give_blocks(r, body, body->arrived, &last) != NGX_OK) return NGX_ERROR;
    *last = body->unread;
    body->unread = NULL;
    while (*last != NULL) last = &(*last)->next;
    if (!body->end_seen || body->end_passed) return NGX_OK;
    buf = add_own_buffer(r, body, &last);
    if (buf == NULL) return NGX_ERROR;
    buf->last_buf = 1;
    body->end_passed = 1;
    return NGX_OK;
}

/// @brief Copies what is new as far as it is allowed to wait here, and gives on what is cleared.
static ngx_int_t
let_flow(ngx_http_request_t *r, Decision *d, ngx_chain_t **out)
{
    DeciderBody *body = &d->body;
    ngx_chain_t **last = out;
    ngx_chain_t *link;

    while (body->unread != NULL && ngx_cp_decider_body_has_room(d) && count_busy(body) <= MAX_BUSY) {
        link = body->unread;
        if (copy_buffer(r, body, link->buf) != NGX_OK) return NGX_ERROR;
        body->unread = link->next;
        ngx_free_chain(r->pool, link);
    }
    ngx_cp_decider_queue_body(d);
    return give_blocks(r, body, ngx_max(allowed_bytes(d), body->passed), &last);
}

ngx_int_t
ngx_cp_decider_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    Decision *d = ngx_cp_decider_find(r);
    DeciderBody *body = &d->body;
    ngx_chain_t *out = NULL;
    ngx_int_t result;

    // nginx reads a fast client on and on before it comes to the event of oas-agent
    if (in != NULL && !ngx_cp_decider_is_final(d)) ngx_cp_decider_read_now();
    body->is_reading = 1;
    if (ngx_cp_decider_is_final(d) && !ngx_cp_decider_is_passing(r, d)) {
        ngx_cp_decider_prepare_answer(r, d);
        return NGX_HTTP_FORBIDDEN;
    }
    ngx_chain_update_chains(r->pool, &body->free, &body->busy, &out, OWN_TAG);
    free_blocks(d);
    if (ngx_cp_decider_is_final(d) && !body->end_seen && body->unread == NULL &&
        (body->mode != BODY_FLOWS || body->passed == body->arrived)) {
        // Nothing waits here, so from now on nginx does everything alone. The blocks go back when the server has them.
        return ngx_http_next_request_body_filter(r, in);
    }
    // nginx can still change its mind about collecting the body until something of it comes
    if (body->mode == BODY_NONE && in != NULL) body->mode = r->request_body_no_buffering ? BODY_FLOWS : BODY_STORED;
    if (take_buffers(r, body, in) != NGX_OK) return NGX_HTTP_INTERNAL_SERVER_ERROR;

    if (ngx_cp_decider_is_final(d)) {
        result = give_all(r, body, &out);
    } else if (body->mode == BODY_FLOWS) {
        result = let_flow(r, d, &out);
    } else {
        send_new(d);
        for (out = body->unread; out != NULL; out = out->next) body->arrived += (uint64_t)ngx_buf_size(out->buf);
        out = body->unread;
        body->unread = NULL;
        result = NGX_OK;
    }
    if (result != NGX_OK) return NGX_HTTP_INTERNAL_SERVER_ERROR;

    // With HTTP/3, nginx expects more bytes again after each call without new ones
    if (body->end_seen) r->request_body->rest = 0;
    result = ngx_http_next_request_body_filter(r, out);
    // The links to buffers of nginx are not needed any more, and the own buffers stay until they are sent
    ngx_chain_update_chains(r->pool, &body->free, &body->busy, &out, OWN_TAG);
    if (result != NGX_OK || ngx_cp_decider_is_final(d)) return result;

    ngx_cp_decider_queue_body(d);
    if (ngx_cp_decider_body_is_full(d) && !d->timer.timer_set) ngx_cp_decider_start_timer(d);
    if (body->end_seen || body->unread != NULL) {
        // nginx begins the time of the client after this, but it is oas-agent or the server that has to do something
        ngx_post_event(&d->still, &ngx_posted_events);
    }
    return NGX_OK;
}
