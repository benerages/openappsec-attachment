// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider.c
/// Everything here runs in the event loop of the worker. A verdict arrives in an event of the connection to oas-agent.
/// It is only stored there, and an event of the request itself goes on with the request.
#include "ngx_cp_decider.h"
#include "ngx_cp_decider_internal.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "ngx_cp_decider_message.h"
#include "ngx_cp_decider_ring.h"
#include "ngx_cp_observer.h"
#include "ngx_http_cp_attachment_module.h"

#define KIND_COUNTERS 0x8006

#define DONE_BYTES 11
#define DONE_LOST 2
#define DONE_ENDED 4
#define DONE_FURTHER 16

#define MAX_TEXT 60000 ///< The most bytes of both forms of the URI together, and of a header.
#define MAX_HEAD_SEGMENTS 480
#define NGX_CP_HTTP_HEADER_TOO_LARGE 431 ///< nginx has only a number of its own for it.
#define SPARE_SEGMENTS 16 ///< The longest message has 16 segments, so not more are left out at the end of the ring.

#define MAX_VERDICTS 128 ///< For each event. The ring never holds more.
#define MAX_DONES 4096
#define MAX_DESCRIPTORS 4
#define ROOM_MSEC 2
#define MAX_BODY_SEGMENTS 248 ///< Pieces of bodies fill only half of the ring, so heads and ends always find room.
#define MAX_WAKES 16 ///< So many times it reads bytes that only wake it, before others have their turn.
#define MAX_PIECES 8 ///< In one turn, so that others have theirs.
#define COUNTERS_MSEC 5000
#define NEWEST_GREETING (DECIDER_ROOM_KIB | DECIDER_EARLIER_PATHS)
#define FIRST_PAUSE_MSEC 100
#define LAST_PAUSE_MSEC 1000

#define BROKEN_REASON "the position of the reader is not valid"

/// The counters in the order of their message.
typedef enum {
    SESSIONS, PASSED, BLOCKED, DOWN_CONNECT, DOWN_LOST, DOWN_FULL, DOWN_TIMEOUT, REFUSED_LENGTH, ABORTED, OPEN, COUNTERS
} Counter;

typedef enum { PEER_AWAY, PEER_GREETING, PEER_READY } PeerState;

/// The connection to oas-agent.
static struct {
    PeerState state;
    ngx_uint_t number; ///< A new one for each attempt.
    uint16_t room_kib; ///< As in the greeting. An older oas-agent does not know the mark for the paths, or no room at all.
    ngx_connection_t *connection;
    unsigned char answer[DECIDER_READY_BYTES];
    size_t answered;
    int descriptors[MAX_DESCRIPTORS];
    ngx_uint_t descriptor_count;
    void *there, *back; ///< The shared memory of both ways.
    ObserverRing to_agent;
    DeciderRing from_agent;
    ngx_uint_t messages; ///< Messages that have come over all connections.
    ngx_msec_t again; ///< When it has connected again at once the last time.
    ngx_uint_t attempts; ///< Attempts without a success before the next one.
    unsigned char (*dones)[DONE_BYTES]; ///< Ends of sessions that had no room, a ring of MAX_DONES.
    ngx_uint_t first_done, done_count;
} peer;

static struct sockaddr_un address; ///< The family is 0 if no location uses oas-agent.
static ngx_msec_t step_msec;
static ngx_flag_t is_old_logged;

static ngx_connection_t no_connection; ///< Own events have this one, with the descriptor -1.
static ngx_event_t attempt_timer; ///< The end of an attempt, or the time for the next one.
static ngx_event_t room_timer;
static ngx_event_t counters_timer;
static ngx_event_t turn; ///< Writes what waits for room, if there can be some at once.
static ngx_event_t notice; ///< Wakes oas-agent once for all messages of a round.
static ngx_event_t leaving; ///< The worker ends and nobody waits any more.

static ngx_rbtree_t sessions;
static ngx_rbtree_node_t no_session;
static ngx_queue_t waiting; ///< Requests whose head is not written.
static ngx_queue_t bodies; ///< Requests with something of the body that is not written. Each has its turn.
static ngx_uint_t undecided; ///< Requests without a verdict.
static uint32_t last_session;

/// The modules with a directive that keeps a request when its client leaves. The settings of a location for the server
/// behind are the first thing in what each of them has for the location.
static const char *const upstream_modules[] = {
    "ngx_http_proxy_module", "ngx_http_fastcgi_module", "ngx_http_uwsgi_module", "ngx_http_scgi_module"
};
#define UPSTREAM_MODULES (sizeof(upstream_modules) / sizeof(*upstream_modules))
static ngx_uint_t upstream_places[UPSTREAM_MODULES]; ///< Where the settings of a location have those of these modules.
static ngx_uint_t upstream_count; ///< An nginx can be without some of them.

static uint64_t counters[COUNTERS];
static uint64_t written_counters[COUNTERS]; ///< The counters as they were written to this connection.

static void connect_to_agent(void);
static void end_connection(const char *reason);

ngx_flag_t
ngx_cp_decider_is_final(const Decision *d)
{
    return d->state >= STATE_PASS;
}

static void
prepare_event(ngx_event_t *event, ngx_event_handler_pt handler, ngx_flag_t cancelable)
{
    ngx_memzero(event, sizeof(*event));
    event->handler = handler;
    event->log = ngx_cycle->log;
    event->data = &no_connection;
    event->cancelable = cancelable;
}

static void
stop_event(ngx_event_t *event)
{
    if (event->timer_set) ngx_del_timer(event);
    if (event->posted) {
        ngx_delete_posted_event(event);
    }
}

// ---------------------------------------------------------------- decisions

/// @brief Gives a session its verdict, or the reason why there is none. Uses nothing that can end the request.
static void
decide(Decision *d, State state, Counter counter)
{
    d->state = state;
    counters[counter]++;
    counters[OPEN]--;
    if (d->timer.timer_set) ngx_del_timer(&d->timer);
    if (d->queued) {
        ngx_queue_remove(&d->queue);
        d->queued = 0;
    }
    if (d->waits || ngx_cp_decider_body_waits(d)) {
        ngx_post_event(&d->wake, &ngx_posted_events);
    }

    if (--undecided > 0 || peer.connection == NULL) return;
    peer.connection->idle = 1;
    if (ngx_exiting) {
        ngx_post_event(&leaving, &ngx_posted_events);
    }
}

/// @brief Decides that the request gets only a status from the module itself.
static void
refuse(Decision *d, ngx_uint_t status, Counter counter)
{
    ngx_memzero(&d->answer, sizeof(d->answer));
    d->answer.status = status;
    decide(d, STATE_REFUSED, counter);
}

static Decision *
find_session(uint32_t session)
{
    ngx_rbtree_node_t *node = sessions.root;

    while (node != &no_session && node->key != session) node = session < node->key ? node->left : node->right;
    return node != &no_session ? (Decision *)(void *)((char *)node - offsetof(Decision, node)) : NULL;
}

/// @brief Does what a message of oas-agent says.
/// @returns 0 if the message is not allowed in the state of its session.
static ngx_flag_t
take_verdict(uint32_t session, const DeciderVerdict *verdict)
{
    Decision *d = find_session(session);

    peer.messages++;
    if (d == NULL || ngx_cp_decider_is_final(d)) return 1;

    if (verdict->verdict == DECIDER_PASS) {
        decide(d, STATE_PASS, PASSED);
        return 1;
    }
    if (verdict->verdict == DECIDER_BLOCK) {
        ngx_cp_decider_keep_answer(&d->answer, d->request->pool, verdict);
        decide(d, STATE_BLOCK, BLOCKED);
        return 1;
    }
    if (verdict->step == DECIDER_STEP_CLEARED) {
        if (!d->went_on || verdict->cleared < d->cleared || verdict->cleared > d->sent) return 0;
        d->cleared = verdict->cleared;
        // The time runs if so much is not cleared that nginx has stopped reading
        if (d->state == STATE_BODY && !d->queued && d->timer.timer_set) {
            if (ngx_cp_decider_body_is_full(d)) ngx_cp_decider_start_timer(d); else ngx_del_timer(&d->timer);
        }
        if (ngx_cp_decider_body_waits(d)) {
            ngx_post_event(&d->wake, &ngx_posted_events);
        }
        return 1;
    }

    if (verdict->step == DECIDER_STEP_ROOM) {
        if (!d->went_on || verdict->cleared < d->room) return 0;
        d->room = verdict->cleared;
        d->heard_of_room = 1;
        // It also comes while the request waits for a place, so that its time begins again
        if (d->timer.timer_set) ngx_cp_decider_start_timer(d);
        ngx_cp_decider_queue_body(d);
        return 1;
    }

    if (d->went_on) return 0;
    d->went_on = 1;
    d->state = d->has_body ? STATE_BODY : STATE_END;
    if (!d->has_body) return 1;
    if (d->timer.timer_set) ngx_del_timer(&d->timer);
    if (d->body.mode == BODY_KEPT) {
        ngx_cp_decider_queue_body(d);
    } else {
        ngx_post_event(&d->wake, &ngx_posted_events);
    }
    return 1;
}

/// @brief Reads what has come from oas-agent, at most MAX_VERDICTS messages.
/// @returns NGX_OK if the ring is empty, NGX_AGAIN if there can be more, NGX_ERROR if the connection has ended.
static ngx_int_t
read_verdicts(void)
{
    unsigned char message[DECIDER_MAX_VERDICT];
    DeciderVerdict verdict;
    uint32_t session;
    size_t length;
    ngx_uint_t i;
    int result;

    for (i = 0; i < MAX_VERDICTS; i++) {
        result = decider_ring_read(&peer.from_agent, message, sizeof(message), &length);
        if (result == 0) return NGX_OK;
        if (result < 0 || decider_parse(message, length, &session, &verdict) != 0 || !take_verdict(session, &verdict)) {
            end_connection("a message of oas-agent is not valid");
            return NGX_ERROR;
        }
    }
    return NGX_AGAIN;
}

void
ngx_cp_decider_read_now(void)
{
    if (peer.state == PEER_READY && read_verdicts() == NGX_AGAIN) {
        ngx_post_event(peer.connection->read, &ngx_posted_next_events);
    }
}

// ---------------------------------------------------------------- messages

void
ngx_cp_decider_start_timer(Decision *d)
{
    d->messages = peer.messages;
    // nginx leaves a timer that is set as it is if the new time is less than 300 ms away
    if (d->timer.timer_set) ngx_del_timer(&d->timer);
    ngx_add_timer(&d->timer, step_msec);
}

/// @brief Checks if oas-agent takes the paths that a request had before. As long as the greeting has no answer, it can.
static ngx_flag_t
knows_paths(void)
{
    return (peer.room_kib & DECIDER_EARLIER_PATHS) != 0;
}

/// @brief Writes the head of a request that waits in the queue, all of it or nothing.
/// @returns NGX_OK, NGX_AGAIN if there is no room, or NGX_ERROR if the connection has ended.
static ngx_int_t
send_head(Decision *d)
{
    int in_use = decider_ring_in_use(&peer.to_agent);
    DeciderHead head;

    if (in_use < 0) {
        end_connection(BROKEN_REASON);
        return NGX_ERROR;
    }
    if (d->segments + SPARE_SEGMENTS > (ngx_uint_t)(OBSERVER_SEGMENTS - 1 - in_use)) {
        if (!d->no_room) ngx_cp_decider_start_timer(d);
        d->no_room = 1;
        return NGX_AGAIN;
    }

    do {
        if (++last_session == 0) last_session = 1;
    } while (find_session(last_session) != NULL);
    head = (DeciderHead) { &peer.to_agent, NULL, d->paths, knows_paths(), last_session, d->further, d->has_body };
    if (ngx_cp_decider_write_head(d->request, &head) != OBSERVER_WRITTEN) {
        end_connection("a head does not fit into the ring");
        return NGX_ERROR;
    }
    ngx_post_event(&notice, &ngx_posted_events);

    ngx_queue_remove(&d->queue);
    d->queued = 0;
    d->session = last_session;
    d->had_session = d->is_sent = 1;
    d->room = peer.room_kib != 0 ? (uint64_t)(peer.room_kib & ~DECIDER_EARLIER_PATHS) * 1024 : UINT64_MAX;
    d->node.key = last_session;
    ngx_rbtree_insert(&sessions, &d->node);
    d->listed = 1;
    d->ended = !d->has_body;
    d->state = STATE_HEAD;
    ngx_cp_decider_start_timer(d);
    return NGX_OK;
}

/// @brief Writes one record that is already complete.
static ObserverResult
write_record(const unsigned char *record, uint16_t size)
{
    const char *fragment = (const char *)record;
    ObserverResult result = observer_ring_write(&peer.to_agent, &fragment, &size, 1);

    if (result == OBSERVER_WRITTEN) {
        ngx_post_event(&notice, &ngx_posted_events);
    }
    return result;
}

/// @brief Writes the ends of sessions that had no room.
/// @returns The result of the last one, OBSERVER_WRITTEN if none is left.
static ObserverResult
write_dones(void)
{
    ObserverResult result;

    while (peer.done_count > 0) {
        result = write_record(peer.dones[peer.first_done], DONE_BYTES);
        if (result != OBSERVER_WRITTEN) return result;
        peer.first_done = (peer.first_done + 1) % MAX_DONES;
        peer.done_count--;
    }
    return OBSERVER_WRITTEN;
}

void
ngx_cp_decider_queue_body(Decision *d)
{
    if (d->queued || !ngx_cp_decider_body_is_left(d)) return;
    ngx_queue_insert_tail(&bodies, &d->queue);
    d->queued = 1;
    ngx_cp_decider_start_timer(d);
    if (!room_timer.timer_set) {
        ngx_post_event(&turn, &ngx_posted_events);
    }
}

ngx_int_t
ngx_cp_decider_write_piece(const char *const *parts, const uint16_t *sizes, uint8_t count)
{
    int in_use = decider_ring_in_use(&peer.to_agent);

    if (in_use > MAX_BODY_SEGMENTS || !ngx_queue_empty(&bodies)) return NGX_DECLINED;
    switch (in_use < 0 ? OBSERVER_BROKEN : observer_ring_write(&peer.to_agent, parts, sizes, count)) {
        case OBSERVER_WRITTEN: {
            ngx_post_event(&notice, &ngx_posted_events);
            return NGX_OK;
        }
        case OBSERVER_BROKEN: {
            end_connection(BROKEN_REASON);
            return NGX_DECLINED;
        }
        default: return NGX_DECLINED;
    }
}

/// @brief Writes one message for each body that waits, over and over.
/// @returns NGX_OK if none is left or another turn follows, NGX_AGAIN if there is no room, or NGX_ERROR if the connection
/// has ended.
static ngx_int_t
write_bodies(void)
{
    ngx_uint_t i;

    for (i = 0; !ngx_queue_empty(&bodies); i++) {
        Decision *d = ngx_queue_data(ngx_queue_head(&bodies), Decision, queue);
        int in_use = decider_ring_in_use(&peer.to_agent);
        ObserverResult result = OBSERVER_BROKEN;

        if (i == MAX_PIECES) {
            ngx_post_event(&turn, &ngx_posted_next_events);
            return NGX_OK;
        }
        if (in_use >= 0) result = ngx_cp_decider_body_write(d, &peer.to_agent, in_use <= MAX_BODY_SEGMENTS);
        if (result == OBSERVER_FULL) return NGX_AGAIN;
        if (result == OBSERVER_BROKEN) {
            end_connection(BROKEN_REASON);
            return NGX_ERROR;
        }
        if (result != OBSERVER_WRITTEN) {
            // Without the bytes there is no verdict
            decide(d, STATE_DOWN, DOWN_LOST);
            continue;
        }
        ngx_post_event(&notice, &ngx_posted_events);
        // nginx has stopped reading until there is room
        if (d->body.unread != NULL && ngx_cp_decider_body_has_room(d)) {
            ngx_post_event(&d->wake, &ngx_posted_events);
        }

        ngx_queue_remove(&d->queue);
        d->queued = ngx_cp_decider_body_is_left(d);
        if (d->queued) {
            ngx_queue_insert_tail(&bodies, &d->queue);
        }
        if (d->queued || d->state == STATE_END || ngx_cp_decider_body_is_full(d)) {
            ngx_cp_decider_start_timer(d);
        } else if (d->timer.timer_set) {
            ngx_del_timer(&d->timer);
        }
    }
    return NGX_OK;
}

/// @brief Writes what waits for room or for the connection, in its order, as far as there is room. Heads go before bodies.
static void
write_waiting(void)
{
    ObserverResult result = write_dones();

    if (result == OBSERVER_BROKEN) {
        end_connection(BROKEN_REASON);
        return;
    }
    while (result == OBSERVER_WRITTEN) {
        ngx_int_t sent;

        if (ngx_queue_empty(&waiting)) {
            sent = write_bodies();
            if (sent == NGX_AGAIN) break;
            return;
        }
        sent = send_head(ngx_queue_data(ngx_queue_head(&waiting), Decision, queue));
        if (sent == NGX_ERROR) return;
        if (sent == NGX_AGAIN) break;
    }
    if (!room_timer.timer_set) ngx_add_timer(&room_timer, ROOM_MSEC);
}

static void
handle_room_timer(ngx_event_t *event)
{
    (void)event;
    if (peer.state == PEER_READY) write_waiting();
}

/// @brief Writes the end of a session. It is not lost if there is no room now.
static void
send_done(const Decision *d, ngx_uint_t status)
{
    unsigned char record[DONE_BYTES];
    ObserverResult result = OBSERVER_FULL;
    uint16_t verdict = 0;
    uint8_t flags = 0;

    if (d->state == STATE_PASS) verdict = DECIDER_PASS;
    if (d->state == STATE_BLOCK) verdict = DECIDER_BLOCK;
    if (d->state == STATE_DOWN && d->sent < d->body.arrived) flags |= DONE_LOST;
    if (d->ended) flags |= DONE_ENDED;
    if (d->further) flags |= DONE_FURTHER;
    observer_done_record(record, d->session, flags, verdict, (uint16_t)status);

    if (peer.done_count == 0) result = write_record(record, sizeof(record));
    if (result == OBSERVER_WRITTEN) return;
    if (result == OBSERVER_BROKEN) {
        end_connection(BROKEN_REASON);
        return;
    }
    if (peer.dones == NULL) peer.dones = ngx_alloc(MAX_DONES * DONE_BYTES, ngx_cycle->log);
    if (peer.dones == NULL || peer.done_count == MAX_DONES) {
        end_connection("oas-agent does not read");
        return;
    }
    memcpy(peer.dones[(peer.first_done + peer.done_count++) % MAX_DONES], record, sizeof(record));
    if (!room_timer.timer_set) ngx_add_timer(&room_timer, ROOM_MSEC);
}

/// @brief Writes the counters if they have changed. If they do not fit, the next run of the timer tries again.
static void
write_counters(ngx_flag_t always)
{
    unsigned char record[6 + sizeof(counters)] = { KIND_COUNTERS & 0xFF, KIND_COUNTERS >> 8 };
    ObserverResult result;

    if (!always && memcmp(counters, written_counters, sizeof(counters)) == 0) return;
    memcpy(record + 6, counters, sizeof(counters));
    result = write_record(record, sizeof(record));
    if (result == OBSERVER_WRITTEN) memcpy(written_counters, counters, sizeof(counters));
    if (result == OBSERVER_BROKEN) end_connection(BROKEN_REASON);
}

static void
handle_counters_timer(ngx_event_t *event)
{
    write_counters(0);
    if (peer.state == PEER_READY) ngx_add_timer(event, COUNTERS_MSEC);
}

// ---------------------------------------------------------------- the connection

/// @brief Checks after a call that does not wait if it only could do nothing now.
static ngx_flag_t
is_nothing_now(void)
{
    return errno == EAGAIN || errno == EINTR;
}

/// @brief Reads and drops the bytes that only wake this side.
/// @returns NGX_OK if none is left, NGX_AGAIN if there can be more, NGX_ERROR if the other side has closed the connection.
static ngx_int_t
drop_bytes(void)
{
    unsigned char bytes[512];
    ngx_uint_t i;

    for (i = 0; i < MAX_WAKES; i++) {
        ssize_t received = recv(peer.connection->fd, bytes, sizeof(bytes), MSG_DONTWAIT);

        if (received < 0 && errno == EAGAIN) return NGX_OK;
        if (received == 0 || (received < 0 && errno != EINTR)) return NGX_ERROR;
    }
    return NGX_AGAIN;
}

/// @brief Writes the last messages of a worker that ends and that nobody waits for, and gives the connection back.
static void
leave(void)
{
    if (peer.state == PEER_READY && write_dones() != OBSERVER_BROKEN) write_counters(0);
    end_connection("the worker ends");
}

static void
handle_leaving(ngx_event_t *event)
{
    (void)event;
    if (ngx_exiting && undecided == 0) leave();
}

static void
handle_notice(ngx_event_t *event)
{
    if (peer.state != PEER_READY) return;
    if (send(peer.connection->fd, "", 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1 || errno == EAGAIN) return;
    if (errno == EINTR) {
        ngx_post_event(event, &ngx_posted_next_events);
        return;
    }
    // What it has written before its end still counts
    if (read_verdicts() != NGX_ERROR) end_connection("oas-agent has closed it");
}

static void
close_descriptors(void)
{
    while (peer.descriptor_count > 0) close(peer.descriptors[--peer.descriptor_count]);
}

/// @brief Reads what is there of the answer to the greeting. The descriptors come with its first bytes.
/// @returns NGX_OK if the connection stands, NGX_AGAIN if bytes are missing, NGX_DECLINED if oas-agent can be an older one
/// that knows less than the greeting says, or NGX_ERROR.
static ngx_int_t
receive_answer(void)
{
    union {
        struct cmsghdr header;
        unsigned char bytes[CMSG_SPACE(MAX_DESCRIPTORS * sizeof(int))];
    } control;
    size_t wanted = peer.answered < DECIDER_REFUSED_BYTES ? DECIDER_REFUSED_BYTES : DECIDER_READY_BYTES;
    struct iovec part = { peer.answer + peer.answered, wanted - peer.answered };
    struct msghdr message;
    struct cmsghdr *header;
    ngx_uint_t count;
    ngx_flag_t is_first;
    ssize_t received;
    int status;

    ngx_memzero(&message, sizeof(message));
    message.msg_iov = &part;
    message.msg_iovlen = 1;
    message.msg_control = &control;
    message.msg_controllen = sizeof(control);
    received = recvmsg(peer.connection->fd, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (received < 0) return is_nothing_now() ? NGX_AGAIN : NGX_ERROR;

    header = CMSG_FIRSTHDR(&message);
    if (header != NULL && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
        count = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        // The kernel gives not more than there is place for. Another group is not as agreed: it takes the place of the
        // one before, so that all are closed.
        is_first = peer.descriptor_count == 0;
        close_descriptors();
        memcpy(peer.descriptors, CMSG_DATA(header), count * sizeof(int));
        peer.descriptor_count = count;
        if (!is_first) return NGX_ERROR;
    }
    if (received == 0 || (message.msg_flags & MSG_CTRUNC)) return NGX_ERROR;
    peer.answered += (size_t)received;
    // A read ends behind the descriptors, and no further event comes for bytes that are there already
    if (peer.answered < wanted) return receive_answer();

    status = decider_check_answer(peer.answer, wanted);
    if (status == 1 && !is_old_logged) {
        is_old_logged = 1;
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0, "oas-agent has an older version and does not decide about requests");
    }
    if (status == DECIDER_WRONG_NUMBER && peer.room_kib != 0) return NGX_DECLINED;
    if (status != 0) return NGX_ERROR;
    if (wanted < DECIDER_READY_BYTES) return receive_answer();

    if (peer.descriptor_count != 2) return NGX_ERROR;
    peer.there = ngx_cp_observer_map(peer.descriptors[0], OBSERVER_BYTES);
    peer.back = ngx_cp_observer_map(peer.descriptors[1], DECIDER_BYTES);
    if (peer.there == NULL || peer.back == NULL) return NGX_ERROR;
    if (observer_ring_init(&peer.to_agent, peer.there, OBSERVER_BYTES, OBSERVER_SEGMENTS) != 0) return NGX_ERROR;
    return decider_ring_init(&peer.from_agent, peer.back, DECIDER_BYTES, DECIDER_SEGMENTS) == 0 ? NGX_OK : NGX_ERROR;
}

/// @brief The connection stands: the counters go first, then what has waited for it.
static void
begin_connection(void)
{
    close_descriptors();
    ngx_del_timer(&attempt_timer);
    peer.state = PEER_READY;
    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0, "the connection to oas-agent stands");
    ngx_add_timer(&counters_timer, COUNTERS_MSEC);
    write_counters(1);
    if (peer.state == PEER_READY) write_waiting();
}

/// @brief Begins the attempt again with a greeting that an older oas-agent knows. The requests go on waiting.
static void
greet_older(void)
{
    ngx_close_connection(peer.connection);
    peer.connection = NULL;
    peer.state = PEER_AWAY;
    // First without the paths, then also without room for a body
    peer.room_kib = knows_paths() ? DECIDER_ROOM_KIB : 0;
    close_descriptors();
    stop_event(&attempt_timer);
    connect_to_agent();
}

/// @brief The read event of the connection.
static void
handle_agent(ngx_event_t *event)
{
    ngx_connection_t *c = event->data;
    ngx_uint_t number = peer.number;
    ngx_int_t dropped;
    ngx_int_t result;

    // nginx has set this mark because the worker ends and the connection is idle
    if (c->close) {
        leave();
        return;
    }
    if (peer.state == PEER_GREETING) {
        result = receive_answer();
        if (result == NGX_ERROR) {
            end_connection("the answer is not valid");
            return;
        }
        if (result == NGX_DECLINED) {
            greet_older();
            return;
        }
        if (result == NGX_OK) begin_connection();
    }
    if (peer.state == PEER_READY) {
        dropped = drop_bytes();
        result = read_verdicts();
        if (result == NGX_ERROR) return;
        if (dropped == NGX_ERROR) {
            end_connection("oas-agent has closed it");
            return;
        }
        if (result == NGX_AGAIN || dropped == NGX_AGAIN) {
            ngx_post_event(c->read, &ngx_posted_next_events);
        }
    }
    if (number != peer.number || peer.state == PEER_AWAY) return;
    c->read->ready = 0; // everything was read, so also the methods other than epoll keep the event
    if (ngx_handle_read_event(c->read, 0) != NGX_OK) end_connection("its events do not work");
}

/// @brief Decides when the next attempt is: at once, then after 100, 200, 400 and 800 ms, then each second.
static void
plan_attempt(void)
{
    ngx_uint_t attempts = peer.attempts++;

    if (address.sun_family == 0 || ngx_exiting) return;
    if (attempts == 0) {
        connect_to_agent();
        return;
    }
    ngx_add_timer(&attempt_timer, ngx_min(FIRST_PAUSE_MSEC << ngx_min(attempts - 1, 4), LAST_PAUSE_MSEC));
}

/// @brief Connects and sends the greeting. If that works, an attempt is running.
static void
connect_to_agent(void)
{
    unsigned char hello[32];
    ngx_connection_t *c = NULL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

    decider_hello(hello, ngx_worker, get_saved_num_of_workers(), getpid(), geteuid(), getegid(), peer.room_kib, step_msec);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0 &&
        send(fd, hello, sizeof(hello), MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)sizeof(hello)) {
        c = ngx_get_connection(fd, ngx_cycle->log);
    }
    if (c == NULL) {
        if (fd >= 0) close(fd);
        plan_attempt();
        return;
    }

    c->read->handler = handle_agent;
    c->read->log = c->log;
    c->write->log = c->log;
    c->idle = undecided == 0;
    peer.connection = c;
    peer.state = PEER_GREETING;
    peer.number++;
    peer.answered = 0;
    ngx_add_timer(&attempt_timer, step_msec);
    if (ngx_handle_read_event(c->read, 0) != NGX_OK) end_connection("its events do not work");
}

/// @brief The time of an attempt is over, or the next one is due.
static void
handle_attempt_timer(ngx_event_t *event)
{
    (void)event;
    if (peer.state == PEER_GREETING) end_connection("the answer does not come");
    else if (peer.state == PEER_AWAY && !ngx_exiting) connect_to_agent();
}

/// @brief Ends the connection, or the attempt. Each request that waits goes on without a verdict, and the next attempt
/// is planned.
/// @param[in] reason The reason for the log.
static void
end_connection(const char *reason)
{
    PeerState state = peer.state;
    ngx_rbtree_node_t *node;
    Decision *d;

    if (state == PEER_AWAY) return;
    peer.state = PEER_AWAY;
    peer.room_kib = NEWEST_GREETING; // the next one can be a newer one
    if (state == PEER_READY) {
        ngx_log_error(ngx_exiting || ngx_terminate ? NGX_LOG_NOTICE : NGX_LOG_ERR, ngx_cycle->log, 0,
            "the connection to oas-agent has ended: %s", reason);
        // At once, but not again and again with an agent that always ends the connection
        peer.attempts = 1;
        if (ngx_current_msec - peer.again >= LAST_PAUSE_MSEC) {
            peer.attempts = 0;
            peer.again = ngx_current_msec;
        }
    }
    ngx_close_connection(peer.connection);
    peer.connection = NULL;
    close_descriptors();
    if (peer.there != NULL) munmap(peer.there, OBSERVER_BYTES);
    if (peer.back != NULL) munmap(peer.back, DECIDER_BYTES);
    peer.there = peer.back = NULL;
    peer.done_count = 0;
    stop_event(&attempt_timer);
    stop_event(&room_timer);
    stop_event(&counters_timer);
    stop_event(&turn);
    stop_event(&notice);

    while (sessions.root != &no_session) {
        node = sessions.root;
        ngx_rbtree_delete(&sessions, node);
        d = (Decision *)(void *)((char *)node - offsetof(Decision, node));
        d->listed = 0;
        if (!ngx_cp_decider_is_final(d)) decide(d, STATE_DOWN, DOWN_LOST);
    }
    while (!ngx_queue_empty(&waiting)) {
        d = ngx_queue_data(ngx_queue_head(&waiting), Decision, queue);
        decide(d, STATE_DOWN, state == PEER_READY ? DOWN_LOST : DOWN_CONNECT);
    }
    plan_attempt();
}

static void
find_upstream_modules(const ngx_cycle_t *cycle)
{
    ngx_uint_t i, j;

    upstream_count = 0;
    for (i = 0; i < cycle->modules_n; i++) {
        for (j = 0; j < UPSTREAM_MODULES; j++) {
            if (strcmp(cycle->modules[i]->name, upstream_modules[j]) != 0) continue;
            upstream_places[upstream_count++] = cycle->modules[i]->ctx_index;
        }
    }
}

void
ngx_cp_decider_init_worker(ngx_cycle_t *cycle)
{
    ngx_cp_attachment_conf_t *conf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_cp_attachment_module);

    if (ngx_process != NGX_PROCESS_WORKER && ngx_process != NGX_PROCESS_SINGLE) return;
    if (conf == NULL || !conf->uses_rust) return;

    ngx_memzero(&address, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, conf->agent_socket.data, conf->agent_socket.len);
    step_msec = conf->agent_timeout;
    peer.room_kib = NEWEST_GREETING;
    find_upstream_modules(cycle);

    no_connection.fd = (ngx_socket_t)-1;
    ngx_rbtree_init(&sessions, &no_session, ngx_rbtree_insert_value);
    ngx_queue_init(&waiting);
    ngx_queue_init(&bodies);
    prepare_event(&attempt_timer, handle_attempt_timer, 1);
    prepare_event(&room_timer, handle_room_timer, 1);
    prepare_event(&counters_timer, handle_counters_timer, 1);
    prepare_event(&turn, handle_room_timer, 0);
    prepare_event(&notice, handle_notice, 0);
    prepare_event(&leaving, handle_leaving, 0);
    plan_attempt();
}

void
ngx_cp_decider_fini_worker(void)
{
    if (address.sun_family == 0) return;
    address.sun_family = 0;
    leave();
    stop_event(&attempt_timer);
}

// ---------------------------------------------------------------- requests

/// @brief The time for a step is over. What is there already still counts, also if it only says that the request waits.
static void
handle_step_timer(ngx_event_t *event)
{
    Decision *d = (Decision *)(void *)((char *)event - offsetof(Decision, timer));
    State state = d->state;
    uint64_t cleared = d->cleared;

    d->heard_of_room = 0;
    ngx_cp_decider_read_now();
    if (ngx_cp_decider_is_final(d)) return;
    if (d->state != state || d->cleared != cleared || d->heard_of_room) {
        // The next step has begun
        if (d->queued || d->state == STATE_END || ngx_cp_decider_body_is_full(d)) ngx_cp_decider_start_timer(d);
        return;
    }
    if (d->state == STATE_CONNECTING) {
        decide(d, STATE_DOWN, d->no_room ? DOWN_FULL : DOWN_CONNECT);
    } else if (d->queued) {
        decide(d, STATE_DOWN, DOWN_FULL);
    } else {
        decide(d, STATE_DOWN, DOWN_TIMEOUT);
    }
    // Without any message in all this time, the others do not wait for their own time
    if (peer.state == PEER_READY && peer.messages == d->messages) end_connection("oas-agent does not answer");
}

static void
send_answer(ngx_http_request_t *r, Decision *d);

/// @brief Checks if nginx waits for its connection to the server behind before it reads more of the body.
static ngx_flag_t
is_connecting(const ngx_http_request_t *r)
{
    return r->reading_body && r->upstream != NULL && r->upstream->cleanup != NULL && !r->upstream->request_sent;
}

/// @brief Ends the attempt to connect to the server behind. The request is still there after it.
static void
end_connecting(ngx_http_request_t *r)
{
    // nginx takes one away, as at the end of the request
    r->main->count++;
    (*r->upstream->cleanup)(r);
}

/// @brief Goes on with a request after its decision, as nginx does it after an event of the client.
static void
handle_wake(ngx_event_t *event)
{
    Decision *d = (Decision *)(void *)((char *)event - offsetof(Decision, wake));
    ngx_http_request_t *r = d->request;
    ngx_connection_t *c = r->connection;

    // An event of the client can have been faster. A pass after the answer waits as well, but it reads no body.
    if (!d->waits && (!ngx_cp_decider_body_waits(d) || r->done)) return;
    ngx_http_set_log_request(c->log, r);
    if (d->waits) {
        r->write_event_handler(r);
    } else if (ngx_cp_decider_is_final(d) && !ngx_cp_decider_is_passing(r, d) && is_connecting(r)) {
        end_connecting(r);
        send_answer(r, d);
    } else {
        r->read_event_handler(r);
    }
    // The request can be gone here
    ngx_http_run_posted_requests(c);
}

/// @brief The whole body is there, or as much as can wait. The client has nothing to do until there is a verdict.
static void
handle_still(ngx_event_t *event)
{
    Decision *d = (Decision *)(void *)((char *)event - offsetof(Decision, still));
    ngx_event_t *read = d->request->connection->read;

    // After the end of the request, the timer is the one of the closing connection. And what has waited can have gone on
    // since the event was posted, so that it is the turn of the client again.
    if (d->request->done || (!d->body.end_seen && d->body.unread == NULL)) return;
    if (!ngx_cp_decider_is_final(d) && read->timer_set) ngx_del_timer(read);
}

/// @brief Ends the pass and its session. Without a verdict, it counts as passed if the head has passed and the request had
/// an answer, for example one that needs no body.
static void
end_pass(Decision *d, ngx_uint_t status, ngx_flag_t is_answered)
{
    d->active = 0;
    d->waits = 0;
    d->body.is_reading = 0;
    if (!ngx_cp_decider_is_final(d)) decide(d, STATE_DOWN, d->went_on && is_answered ? PASSED : ABORTED);
    stop_event(&d->wake);
    stop_event(&d->still);
    if (!d->listed) return;
    ngx_rbtree_delete(&sessions, &d->node);
    d->listed = 0;
    send_done(d, status);
}

/// @brief The cleanup of the request. Its memory ends at the moment, so nothing is taken from there.
static void
handle_cleanup(void *data)
{
    Decision *d = data;
    ngx_http_request_t *r = d->request;

    if (d->active) end_pass(d, r->err_status ? r->err_status : r->headers_out.status, r->header_sent);
    ngx_cp_decider_body_free(d);
}

Decision *
ngx_cp_decider_find(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cleanup;

    if (address.sun_family == 0) return NULL;
    for (cleanup = r->pool->cleanup; cleanup != NULL; cleanup = cleanup->next) {
        if (cleanup->handler == handle_cleanup) return cleanup->data;
    }
    return NULL;
}

ngx_flag_t
ngx_cp_decider_owns(ngx_http_request_t *r)
{
    Decision *d = ngx_cp_decider_find(r->main);

    return d != NULL && d->active;
}

void
ngx_cp_decider_release(ngx_http_request_t *r)
{
    Decision *d = ngx_cp_decider_find(r);

    if (d != NULL && d->active) end_pass(d, r->err_status, 1);
}

/// @brief Marks the paths among the cleanups of the request. An internal redirect clears the contexts of the modules, but
/// not these.
static void
handle_paths_cleanup(void *data)
{
    (void)data;
}

static DeciderPaths *
find_paths(const ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cleanup;

    for (cleanup = r->pool->cleanup; cleanup != NULL; cleanup = cleanup->next) {
        if (cleanup->handler == handle_paths_cleanup) return cleanup->data;
    }
    return NULL;
}

/// @brief Gives the path of the client before the request has had any location. nginx can have led it already to the page for
/// an error in its head. Then the parser of nginx reads the address once more, and writes only to a copy.
/// @returns NGX_OK or NGX_ERROR.
static ngx_int_t
get_first_path(ngx_http_request_t *r, ngx_str_t *path)
{
    ngx_http_core_srv_conf_t *conf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);
    ngx_http_request_t copy;

    *path = r->uri;
    if (r->valid_unparsed_uri || r->unparsed_uri.len == 0) return NGX_OK;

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

ngx_int_t
ngx_cp_decider_keep_path(ngx_http_request_t *r)
{
    const ngx_http_core_loc_conf_t *location = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    ngx_pool_cleanup_t *cleanup;
    DeciderPaths *paths;

    if (r != r->main) return NGX_DECLINED;
    paths = find_paths(r);
    if (paths == NULL) {
        cleanup = ngx_pool_cleanup_add(r->pool, sizeof(DeciderPaths));
        if (cleanup == NULL) return NGX_HTTP_INTERNAL_SERVER_ERROR;
        cleanup->handler = handle_paths_cleanup;
        paths = cleanup->data;
        ngx_memzero(paths, sizeof(*paths));
        if (get_first_path(r, &paths->first.text) != NGX_OK) return NGX_HTTP_INTERNAL_SERVER_ERROR;
        paths->last = &paths->first;
    } else if (location->named) {
        // No path led to a location with a name, so the one before stays
        return NGX_DECLINED;
    }
    paths->now = r->uri;
    return NGX_DECLINED;
}

/// @brief Keeps the path of the last session before the next one begins.
static ngx_int_t
keep_session(Decision *d)
{
    DeciderPaths *paths = d->paths;
    DeciderPath *path = paths->last;

    if (!d->is_sent) return NGX_OK;
    d->is_sent = 0;
    if (path->had_session || path->text.len != d->path.len || ngx_memcmp(path->text.data, d->path.data, d->path.len) != 0) {
        path = ngx_pcalloc(d->request->pool, sizeof(DeciderPath));
        if (path == NULL) return NGX_ERROR;
        path->text = d->path;
        paths->last->next = path;
        paths->last = path;
    }
    path->had_session = 1;
    path->has_passed = d->state == STATE_PASS;
    return NGX_OK;
}

/// @brief Gives the status for a request with a URI or a header that is too long to be examined, or 0.
static ngx_uint_t
check_lengths(const Decision *d)
{
    const ngx_http_request_t *r = d->request;
    size_t length = r->unparsed_uri.len + d->paths->now.len;
    const DeciderPath *path;
    const ngx_list_part_t *part;
    const ngx_table_elt_t *header;
    ngx_uint_t i;

    if (ngx_cp_decider_has_earlier(d->paths)) {
        for (path = &d->paths->first; path != NULL; path = path->next) length += path->text.len;
    }
    if (length > MAX_TEXT) return NGX_HTTP_REQUEST_URI_TOO_LARGE;
    for (part = &r->headers_in.headers.part; part != NULL; part = part->next) {
        for (header = part->elts, i = 0; i < part->nelts; i++) {
            if (header[i].key.len + header[i].value.len > MAX_TEXT) return NGX_CP_HTTP_HEADER_TOO_LARGE;
        }
    }
    return 0;
}

/// @brief Begins the session of a pass. It can be decided at once.
static void
begin_pass(Decision *d)
{
    ngx_http_request_t *r = d->request;
    ngx_uint_t status = check_lengths(d);
    DeciderHead count;

    d->path = d->paths->now;
    d->state = STATE_CONNECTING;
    d->segments = 0;
    d->sent = d->cleared = 0;
    d->active = 1;
    d->no_room = d->went_on = d->ended = d->waits = d->decided = d->answer_due = d->is_answer = 0;
    d->further = d->had_session;
    d->has_body = ngx_cp_decider_body_begin(d);
    counters[SESSIONS]++;
    counters[OPEN]++;
    undecided++;
    if (peer.connection != NULL) peer.connection->idle = 0;

    // The headers are not too long here, so only the start can be
    count = (DeciderHead) { NULL, &d->segments, d->paths, knows_paths(), 0, d->further, d->has_body };
    if (status == 0 && ngx_cp_decider_write_head(r, &count) != OBSERVER_WRITTEN) status = NGX_HTTP_REQUEST_URI_TOO_LARGE;
    if (status == 0 && d->segments > MAX_HEAD_SEGMENTS) status = NGX_CP_HTTP_HEADER_TOO_LARGE;
    if (status != 0) {
        refuse(d, status, REFUSED_LENGTH);
        return;
    }

    // A worker that ends has given its connection back, and makes a new one for a request that still comes
    if (peer.state == PEER_AWAY && ngx_exiting) connect_to_agent();
    if (peer.state == PEER_AWAY) {
        decide(d, STATE_DOWN, DOWN_CONNECT);
        return;
    }
    d->no_room = peer.state == PEER_READY && (peer.done_count > 0 || !ngx_queue_empty(&waiting));
    ngx_queue_insert_tail(&waiting, &d->queue);
    d->queued = 1;
    ngx_cp_decider_start_timer(d);
    if (peer.state == PEER_READY && !d->no_room) write_waiting();
}

ngx_flag_t
ngx_cp_decider_is_passing(ngx_http_request_t *r, const Decision *d)
{
    ngx_cp_attachment_conf_t *conf = ngx_http_get_module_loc_conf(r, ngx_http_cp_attachment_module);

    return d->state == STATE_PASS || (d->state == STATE_DOWN && conf->agent_down == NGX_CP_AGENT_DOWN_PASS);
}

/// @brief Checks if bytes of the client are left that belong to the body, or are behind it in the buffer of the body. nginx
/// moves these to the next request only if it finishes the body.
static ngx_flag_t
is_body_open(const ngx_http_request_t *r)
{
    const ngx_http_request_body_t *rb = r->request_body;

    if (rb == NULL || (!r->headers_in.chunked && r->headers_in.content_length_n <= 0)) return 0;
    return rb->rest != 0 || r->reading_body || (!rb->last_saved && rb->buf != NULL && rb->buf->pos != rb->buf->last);
}

void
ngx_cp_decider_prepare_answer(ngx_http_request_t *r, Decision *d)
{
    if (d->state == STATE_DOWN) {
        ngx_memzero(&d->answer, sizeof(d->answer));
        d->answer.status = NGX_HTTP_SERVICE_UNAVAILABLE;
    }
    d->answer_due = 1;
    r->error_page = 1; // so nginx does not look for another page
    if (is_body_open(r)) {
        r->keepalive = 0;
        r->lingering_close = 1;
    }
}

/// @brief Ends the request with its answer, which the filter of the response header makes. Nothing of the request can be
/// used after it.
static void
send_answer(ngx_http_request_t *r, Decision *d)
{
    ngx_cp_decider_prepare_answer(r, d);
    ngx_http_finalize_request(r, NGX_HTTP_FORBIDDEN);
}

/// @brief Checks if nginx ends the request when its client closes the connection, or only its sending side, before the
/// answer. It does so if the request goes to a server, unless the location says that it does not matter. A file is sent
/// in any case, and a pass after the answer does not need the client.
static ngx_flag_t
needs_client(const ngx_http_request_t *r)
{
    ngx_uint_t i;

    if (r->post_action || r->content_handler == NULL) return 0;
    for (i = 0; i < upstream_count; i++) {
        const ngx_http_upstream_conf_t *upstream = r->loc_conf[upstream_places[i]];

        if (upstream->ignore_client_abort == 1) return 0;
    }
    return 1;
}

/// @brief Checks if a client of HTTP/3 has cancelled the request. ngx_http_test_reading does not see it.
static ngx_flag_t
is_cancelled(const ngx_http_request_t *r)
{
#if (NGX_HTTP_V3)
    return r->connection->quic != NULL && r->connection->write->error;
#else
    (void)r;
    return 0;
#endif
}

/// @brief The write handler of a request that waits in the access phase. nginx can call it at any time.
static void
wait_for_head(ngx_http_request_t *r)
{
    Decision *d = ngx_cp_decider_find(r);

    if (needs_client(r) && is_cancelled(r)) {
        ngx_http_finalize_request(r, NGX_HTTP_CLIENT_CLOSED_REQUEST);
        return;
    }
    if (d == NULL) return;
    // A body that is not read yet follows after the access phase
    if (!ngx_cp_decider_is_final(d) && (d->state != STATE_BODY || d->body.mode == BODY_KEPT)) return;
    d->waits = 0;
    if (ngx_cp_decider_is_final(d) && !ngx_cp_decider_is_passing(r, d)) {
        send_answer(r, d);
        return;
    }
    if (ngx_handle_read_event(r->connection->read, 0) != NGX_OK) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }
    d->decided = 1;
    r->read_event_handler = ngx_http_block_reading;
    r->write_event_handler = ngx_http_core_run_phases;
    ngx_http_core_run_phases(r);
}

ngx_int_t
ngx_cp_decider_handler(ngx_http_request_t *r)
{
    ngx_event_t *read = r->connection->read;
    Decision *d = ngx_cp_decider_find(r);
    ngx_pool_cleanup_t *cleanup;

    if (d != NULL && d->active && d->decided) {
        d->decided = 0;
        return NGX_DECLINED;
    }
    if (d == NULL) {
        cleanup = ngx_pool_cleanup_add(r->pool, sizeof(Decision));
        if (cleanup == NULL) return NGX_HTTP_INTERNAL_SERVER_ERROR;
        d = cleanup->data;
        ngx_memzero(d, sizeof(*d));
        d->request = r;
        prepare_event(&d->wake, handle_wake, 0);
        prepare_event(&d->still, handle_still, 0);
        prepare_event(&d->timer, handle_step_timer, 0);
        cleanup->handler = handle_cleanup;
    }
    // Another session follows, so the status is not the one that the client gets
    if (d->active) end_pass(d, knows_paths() ? 0 : r->err_status, 1);
    d->paths = find_paths(r);
    if (d->paths == NULL || keep_session(d) != NGX_OK) return NGX_HTTP_INTERNAL_SERVER_ERROR;
    begin_pass(d);

    if (ngx_cp_decider_is_final(d)) {
        if (ngx_cp_decider_is_passing(r, d)) return NGX_DECLINED;
        send_answer(r, d);
        return NGX_DONE;
    }

    // A client that leaves is seen while the request waits, as nginx sees it while a server works on the request
    r->read_event_handler = needs_client(r) ? ngx_http_test_reading : ngx_http_block_reading;
    r->write_event_handler = wait_for_head;
    if (read->ready) {
        ngx_post_event(read, &ngx_posted_events);
    } else if (ngx_handle_read_event(read, 0) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
#if (NGX_HTTP_V3)
    if (r->connection->quic != NULL && ngx_handle_write_event(r->connection->write, 0) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
#endif
    d->waits = 1;
    return NGX_AGAIN;
}

ngx_flag_t
ngx_cp_decider_is_answer(ngx_http_request_t *r)
{
    Decision *d = r == r->main ? ngx_cp_decider_find(r) : NULL;

    return d != NULL && d->is_answer;
}

ngx_int_t
ngx_cp_decider_header_filter(ngx_http_request_t *r)
{
    Decision *d = r == r->main ? ngx_cp_decider_find(r) : NULL;

    if (d == NULL || !d->answer_due) return ngx_http_next_response_header_filter(r);
    d->answer_due = 0;
    d->is_answer = 1;
    return ngx_cp_decider_write_answer(r, &d->answer);
}
