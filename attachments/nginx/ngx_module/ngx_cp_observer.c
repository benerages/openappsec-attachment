// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_observer.c
/// The worker waits for each thread of the module, so only one thread at a time is in this file and no lock is needed.
/// Only the timer connects and writes to the log. A thread can end at each system call: flags, counters and the mark
/// that a connection has ended are always stored before it.
#include "ngx_cp_observer.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#include "ngx_cp_hooks.h"
#include "ngx_cp_observer_ring.h"
#include "ngx_cp_utils.h"
#include "ngx_http_cp_attachment_module.h"

#define PERIOD_MSEC 5000
#define ANSWER_BYTES 16
#define MAX_DESCRIPTORS 4
#define ALL_SEALS (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)

#define BROKEN_REASON "the position of the reader is not valid"

#define FLAG_ANSWERED 1
#define FLAG_LOST 2
#define FLAG_INSPECTED 4
#define FLAG_BLOCKED_RESPONSE 8
#define FLAG_INTERNAL 16
#define FLAG_WAITED 32

/// The connection to oas-agent. It stands if number is not 0. If only fd is there, the answer is still missing.
static struct {
    int fd;
    void *memory;
    uint32_t number;
    uint32_t last_number;
    ngx_uint_t looks; ///< How many times the timer has looked for the answer.
    const char *end_reason; ///< Set when a connection that stood has ended, until the timer writes it to the log.
    ObserverRing ring;
} peer = { .fd = -1 };

/// The timer looks for the answer 50 ms, 200 ms, 1 s and 5 s after the greeting.
static const ngx_msec_t answer_delays[] = { 50, 150, 800, 4000 };

static struct sockaddr_un address; ///< The family is 0 if the observer is off.
static ngx_event_t timer;
static ngx_connection_t timer_connection;

static ObserverCounters counters;
static ObserverCounters written_counters; ///< The counters as they were written to this connection.

static ngx_http_cp_session_data *current_session; ///< The session of the thread, NULL if it is not observed.
static uint32_t current_session_id;

/// What the cleanup of a session needs.
typedef struct {
    ngx_http_cp_session_data *session;
    ngx_http_request_t *request;
} ngx_cp_observer_cleanup;

/// @brief Ends the connection, or the attempt to connect.
/// @param[in] reason The reason for the log.
static void
end_connection(const char *reason)
{
    int fd = peer.fd;
    void *memory = peer.memory;
    int state;

    // These steps belong together, so the thread is not ended between them
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state);
    if (peer.number != 0) peer.end_reason = reason;
    peer.number = 0;
    peer.memory = NULL;
    peer.fd = -1;
    if (memory != NULL) munmap(memory, OBSERVER_BYTES);
    if (fd >= 0) close(fd);
    pthread_setcancelstate(state, NULL);
}

/// @brief Checks after a call that does not wait if it only could do nothing now. A signal is no error of the connection.
static ngx_flag_t
is_nothing_now(void)
{
    return errno == EAGAIN || errno == EINTR;
}

/// @brief Tells the other side to look into the ring. The value is not used there.
/// @param[in] session_id Session's Id.
static void
wake(uint32_t session_id)
{
    ssize_t sent = send(peer.fd, &session_id, sizeof(session_id), MSG_DONTWAIT | MSG_NOSIGNAL);

    if (sent == (ssize_t)sizeof(session_id) || (sent < 0 && is_nothing_now())) return;
    end_connection("oas-agent cannot be woken");
}

/// @brief Checks if the connection of the session is still there.
static ngx_flag_t
is_connected(const ngx_http_cp_session_data *session)
{
    return session->observer.connection != 0 && session->observer.connection == peer.number;
}

/// @brief Gives the session of the thread, if it is observed and has this Id.
static ngx_http_cp_session_data *
find_session(uint32_t session_id)
{
    return current_session != NULL && current_session_id == session_id ? current_session : NULL;
}

/// @brief Writes a message of a session. After the first one that does not fit, nothing more is written.
static void
write_message(ngx_http_cp_session_data *session, const char *const *fragments, const uint16_t *sizes, uint8_t count)
{
    ObserverResult result;

    if (session->observer.lost || !is_connected(session)) return;
    result = observer_ring_write(&peer.ring, fragments, sizes, count);
    if (result == OBSERVER_WRITTEN) return;
    session->observer.lost = 1;
    if (result == OBSERVER_BROKEN) end_connection(BROKEN_REASON);
}

/// @brief Checks if a verdict blocks.
static ngx_flag_t
is_blocking(ServiceVerdict verdict)
{
    return verdict == TRAFFIC_VERDICT_DROP || verdict == TRAFFIC_VERDICT_CUSTOM_RESPONSE;
}

/// @brief Writes the end of a session and counts it. Returns the result of the ring.
static ObserverResult
write_done(const ngx_http_cp_session_data *session, const ngx_http_request_t *request)
{
    const ngx_cp_observer_session *observer = &session->observer;
    ngx_uint_t status = request->err_status ? request->err_status : request->headers_out.status;
    unsigned char record[11];
    const char *fragment = (const char *)record;
    uint16_t size;
    uint8_t flags = 0;

    if (observer->answered) flags |= FLAG_ANSWERED;
    if (observer->lost) flags |= FLAG_LOST;
    if (observer->ended) flags |= FLAG_INSPECTED;
    if (observer->response && !observer->blocked && is_blocking(session->verdict)) flags |= FLAG_BLOCKED_RESPONSE;
    if (observer->internal) flags |= FLAG_INTERNAL;
    if (observer->waited) flags |= FLAG_WAITED;

    size = observer_done_record(record, session->session_id, flags, (uint16_t)session->verdict, (uint16_t)status);
    return observer_ring_write(&peer.ring, &fragment, &size, 1);
}

/// @brief The cleanup of an observed session. The pool of the request is not used here, it ends at the moment.
/// @param[in] data Pointer to ngx_cp_observer_cleanup.
static void
finish_session(void *data)
{
    ngx_cp_observer_cleanup *cleanup = data;
    ngx_http_cp_session_data *session = cleanup->session;
    ObserverResult result;

    if (current_session == session) current_session = NULL;

    if (!session->observer.started) {
        counters.unsent++;
        return;
    }
    if (!is_connected(session)) {
        counters.unobserved++;
        return;
    }
    result = write_done(session, cleanup->request);
    if (result == OBSERVER_BROKEN) {
        counters.unobserved++;
        end_connection(BROKEN_REASON);
        return;
    }
    if (result == OBSERVER_WRITTEN) {
        counters.written++;
    } else {
        counters.dropped++;
    }
    wake(session->session_id);
}

/// @brief Checks if the location of the request is observed.
static ngx_flag_t
is_observed(ngx_http_request_t *request)
{
    ngx_cp_attachment_conf_t *conf;

    if (address.sun_family == 0) return 0;
    conf = ngx_http_get_module_loc_conf(request, ngx_http_cp_attachment_module);
    return conf != NULL && conf->observer == 1;
}

void
ngx_cp_observer_begin(ngx_http_request_t *request, ngx_http_cp_session_data *session)
{
    ngx_pool_cleanup_t *cleanup;
    ngx_cp_observer_cleanup *data;

    if (!is_observed(request)) return;

    cleanup = ngx_pool_cleanup_add(request->pool, sizeof(ngx_cp_observer_cleanup));
    if (cleanup == NULL) return;
    data = cleanup->data;
    data->session = session;
    data->request = request;
    cleanup->handler = finish_session;

    counters.sessions++;
    session->observer.observed = 1;
    session->observer.internal = request->internal;
    session->observer.connection = peer.number;
}

void
ngx_cp_observer_enter(ngx_http_cp_session_data *session)
{
    // Only an observed session has the cleanup that forgets the pointer
    current_session = session != NULL && session->observer.observed ? session : NULL;
    current_session_id = current_session != NULL ? session->session_id : 0;
}

void
ngx_cp_observer_send(uint32_t session_id, char **fragments, const uint16_t *sizes, uint8_t count)
{
    ngx_http_cp_session_data *session = find_session(session_id);
    uint16_t kind;

    if (session == NULL || count == 0 || sizes[0] < sizeof(kind)) return;
    memcpy(&kind, fragments[0], sizeof(kind));

    if (kind > REQUEST_END) {
        if (kind <= CONTENT_LENGTH) session->observer.response = 1;
        return;
    }
    if (kind == REQUEST_START) session->observer.started = 1;
    if (kind == REQUEST_END) session->observer.ended = 1;
    write_message(session, (const char *const *)fragments, sizes, count);
}

void
ngx_cp_observer_waited(uint32_t session_id)
{
    ngx_http_cp_session_data *session = find_session(session_id);

    if (session != NULL) session->observer.waited = 1;
}

void
ngx_cp_observer_refused(uint32_t session_id)
{
    ngx_http_cp_session_data *session = find_session(session_id);

    if (session != NULL && !session->observer.response) session->observer.lost = 1;
}

void
ngx_cp_observer_answer(
    uint32_t session_id,
    ServiceVerdict verdict,
    uint32_t wait_us,
    const char *uuid,
    size_t uuid_len
)
{
    ngx_http_cp_session_data *session = find_session(session_id);
    unsigned char record[85];
    const char *fragment = (const char *)record;
    struct timespec now;
    uint64_t at_ns;
    uint16_t size;

    if (session == NULL) return;
    clock_gettime(CLOCK_MONOTONIC, &now);
    at_ns = (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;

    session->observer.answered = 1;
    session->observer.blocked = is_blocking(verdict);
    size = observer_answer_record(record, session_id, (uint16_t)verdict, wait_us, at_ns, uuid, uuid_len);
    write_message(session, &fragment, &size, 1);
    if (is_connected(session)) wake(session_id);
}

void
ngx_cp_observer_transparent(ngx_http_request_t *request)
{
    if (is_observed(request) && is_ngx_cp_attachment_disabled(request) == 0) counters.transparent++;
}

/// @brief Writes the counters into the ring. If they do not fit, the next run of the timer tries again.
static void
write_counters(void)
{
    unsigned char record[54];
    const char *fragment = (const char *)record;
    uint16_t size = observer_counters_record(record, &counters);
    ObserverResult result = observer_ring_write(&peer.ring, &fragment, &size, 1);

    if (result == OBSERVER_WRITTEN) written_counters = counters;
    if (result == OBSERVER_BROKEN) end_connection(BROKEN_REASON);
}

/// @brief Checks the shared memory that the other side has sent, and maps it.
/// @returns The memory, or NULL if anything is not as agreed.
static void *
map_memory(int fd)
{
    struct stat info;
    struct statfs file_system;
    void *memory;
    int seals = fcntl(fd, F_GET_SEALS);

    // The size cannot change, all pages are there, and they are neither in a file on a disk nor huge
    if (seals < 0 || (seals & ALL_SEALS) != ALL_SEALS) return NULL;
    if (fstat(fd, &info) != 0 || info.st_size < (off_t)OBSERVER_BYTES) return NULL;
    if (fstatfs(fd, &file_system) != 0 || file_system.f_type != TMPFS_MAGIC) return NULL;
    if ((off_t)info.st_blocks * 512 < info.st_size) return NULL;

    memory = mmap(NULL, OBSERVER_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    return memory == MAP_FAILED ? NULL : memory;
}

/// @brief Looks once if the other side has answered the greeting. If the answer is right, the connection stands.
/// @returns NGX_OK, NGX_AGAIN if there is no answer yet, or NGX_ERROR.
static ngx_int_t
receive_answer(void)
{
    unsigned char answer[ANSWER_BYTES + 1];
    union {
        struct cmsghdr header;
        unsigned char bytes[CMSG_SPACE(MAX_DESCRIPTORS * sizeof(int))];
    } control;
    struct iovec part = { answer, sizeof(answer) };
    struct msghdr message;
    struct cmsghdr *header;
    int descriptors[MAX_DESCRIPTORS];
    size_t count = 0;
    size_t i;
    ssize_t received;
    void *memory = NULL;

    ngx_memzero(&message, sizeof(message));
    message.msg_iov = &part;
    message.msg_iovlen = 1;
    message.msg_control = &control;
    message.msg_controllen = sizeof(control);
    received = recvmsg(peer.fd, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (received < 0) return is_nothing_now() ? NGX_AGAIN : NGX_ERROR;

    // All descriptors are in one header, and the socket is not set to give any other
    header = CMSG_FIRSTHDR(&message);
    if (header != NULL && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
        count = ngx_min((header->cmsg_len - CMSG_LEN(0)) / sizeof(int), MAX_DESCRIPTORS);
        memcpy(descriptors, CMSG_DATA(header), count * sizeof(int));
    }
    if (received == ANSWER_BYTES && count == 1 && !(message.msg_flags & MSG_CTRUNC) &&
        observer_check_answer(answer) == 0) {
        memory = map_memory(descriptors[0]);
    }
    for (i = 0; i < count; i++) close(descriptors[i]);
    if (memory == NULL) return NGX_ERROR;

    peer.memory = memory;
    if (observer_ring_init(&peer.ring, memory, OBSERVER_BYTES, OBSERVER_SEGMENTS) != 0) return NGX_ERROR;
    if (++peer.last_number == 0) peer.last_number = 1;
    peer.number = peer.last_number;
    return NGX_OK;
}

/// @brief Connects and sends the greeting. Nothing here waits.
static ngx_int_t
connect_to_peer(void)
{
    unsigned char hello[24];

    peer.looks = 0;
    peer.fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (peer.fd < 0) return NGX_ERROR;
    if (connect(peer.fd, (struct sockaddr *)&address, sizeof(address)) != 0) return NGX_ERROR;

    observer_hello(hello, ngx_worker, get_saved_num_of_workers(), getpid(), geteuid(), getegid());
    if (send(peer.fd, hello, sizeof(hello), MSG_DONTWAIT | MSG_NOSIGNAL) != (ssize_t)sizeof(hello)) return NGX_ERROR;
    return NGX_OK;
}

/// @brief Writes one line to the log if a connection that stood has ended, also in a thread.
static void
log_end(void)
{
    if (peer.end_reason == NULL) return;
    write_dbg(DBG_LEVEL_INFO, "The connection to oas-agent has ended: %s", peer.end_reason);
    peer.end_reason = NULL;
}

/// @brief Does the next step of the connection.
/// @returns The time until the next step.
static ngx_msec_t
advance_connection(void)
{
    ngx_int_t result;
    unsigned char byte;

    if (peer.number != 0) {
        // The other side never sends anything after its answer
        if (recv(peer.fd, &byte, 1, MSG_DONTWAIT) >= 0 || !is_nothing_now()) {
            end_connection("oas-agent has closed it");
        } else if (memcmp(&counters, &written_counters, sizeof(counters)) != 0) {
            write_counters();
        }
        if (peer.number != 0) return PERIOD_MSEC;
    }
    log_end();

    if (peer.fd < 0) {
        if (connect_to_peer() == NGX_OK) return answer_delays[0];
    } else {
        result = receive_answer();
        if (result == NGX_OK) {
            write_dbg(DBG_LEVEL_INFO, "The connection %u to oas-agent stands", peer.number);
            write_counters();
            return PERIOD_MSEC;
        }
        peer.looks++;
        if (result == NGX_AGAIN && peer.looks < sizeof(answer_delays) / sizeof(answer_delays[0])) {
            return answer_delays[peer.looks];
        }
    }
    end_connection(NULL);
    return PERIOD_MSEC;
}

static void
handle_timer(ngx_event_t *event)
{
    ngx_add_timer(event, advance_connection());
}

void
ngx_cp_observer_init_worker(ngx_cycle_t *cycle, ngx_str_t *socket_path)
{
    if (ngx_process != NGX_PROCESS_WORKER && ngx_process != NGX_PROCESS_SINGLE) return;
    if (socket_path == NULL || socket_path->len == 0 || socket_path->len >= sizeof(address.sun_path)) return;

    memcpy(address.sun_path, socket_path->data, socket_path->len);
    address.sun_path[socket_path->len] = '\0';
    address.sun_family = AF_UNIX;

    timer_connection.fd = (ngx_socket_t)-1;
    timer.handler = handle_timer;
    timer.log = cycle->log;
    timer.data = &timer_connection;
    timer.cancelable = 1;
    ngx_add_timer(&timer, 0);
}

void
ngx_cp_observer_fini_worker(void)
{
    if (address.sun_family == 0) return;
    if (timer.timer_set) ngx_del_timer(&timer);
    if (peer.number != 0) write_counters();
    end_connection("the worker ends");
    log_end();
    address.sun_family = 0;
}
