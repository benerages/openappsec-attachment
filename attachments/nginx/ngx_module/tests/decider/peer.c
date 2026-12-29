// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file peer.c
/// @brief The other side of the decider for the tests, in place of oas-agent.
///
/// peer MODE SOCKET [SOCKET2]
/// MODE: answer          answers as the header X-Peer of a request says
///       silent          reads everything and never answers
///       stop=MS         does not read for so long after the greeting, but shows every 100 ms that it is there
///       close=N         ends each connection after N messages
///       slow-greeting   answers the greeting after 1.5 s and in two parts
///       two-parts       answers the greeting in two parts, one directly after the other
///       more-descriptors  the same, and the second part has descriptors as well
///       old             knows only version 1
///       older           knows no room for a body, and answers only the greeting without one
///       no-paths        knows it, but not the paths before a redirect, and answers only the greeting without them
///       later           has no policy in the first 3 s
///       one-descriptor  leaves out the second ring
///       chatty=MS       wakes the other side without a pause for so long after the greeting, and answers as well
/// X-Peer: head=go|pass|block|none; end=pass|block|none; wait=MS; status=N; form=N; flags=N; retry=N; title=, text= and
/// location= with %XX for any byte; gather=N keeps the verdict until N requests wait; bad=NAME sends something that is
/// not allowed, see send_bad. Without it, or without a name in it: head=pass, end=pass, status=403.
/// For the body: clear=N clears up to N bytes, and more=MS after that time what has come by then. Without it, everything is
/// cleared at once. early=pass|block with at=N decides after N bytes; find=TEXT blocks if the text is anywhere in the
/// body; room=N says after the head that there is room for so many bytes, and room-after=MS after that time that there is
/// room for everything, which it otherwise says at once; tell=MS says again and again that the request waits;
/// later=MS waits before the verdict at the end, and before the one of early; rest=MS with at=N does not read for so long
/// after N bytes, but shows that it is there; leave=N ends the connection after N bytes; sum=0 makes no checksum, for
/// measurements.
///
/// Writes one line to stdout for each message, also for its own ones (kind 9001): milliseconds, number of the
/// connection, session, kind in hexadecimal, fields as name=value. Lines about the connections go to stderr. On SOCKET2
/// it only counts connections. Ends with 1 if a message, a greeting or the order of the messages is not valid.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "../../ngx_cp_decider_ring.h"
#include "../../ngx_cp_observer_ring.h"

#define EMPTY 0xFFFEu
#define MAX_CONNECTIONS 32
#define MAX_SESSIONS 4096
#define ALL_SEALS (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)
#define NEVER INT64_MAX

typedef enum { ANSWER, SILENT, STOP, CLOSE, SLOW_GREETING, TWO_PARTS, MORE_DESCRIPTORS, OLD, OLDER, NO_PATHS, LATER, ONE_DESCRIPTOR, CHATTY, MODES } Mode;

static const char *const mode_names[MODES] = {
    "answer", "silent", "stop", "close", "slow-greeting", "two-parts", "more-descriptors", "old", "older", "no-paths", "later", "one-descriptor",
    "chatty"
};

typedef struct {
    int fd; ///< -1 if the place is free.
    unsigned int number;
    unsigned int greeted; ///< Bytes of the greeting that have arrived.
    unsigned char greeting[32];
    int64_t answer_at; ///< When the greeting is answered.
    int64_t read_from; ///< Does not read the ring before this time.
    int64_t shown_at; ///< When it has shown the last time that it is there.
    unsigned int messages;
    unsigned int room_kib; ///< What the greeting says.
    int leaves; ///< A request wants the connection to end.
    void *there, *back;
    DeciderRing from_module; ///< The reader is that of the way back, with other sizes.
    ObserverRing to_module;
} Connection;

typedef enum { STARTED, HEADERS_END, ENDED } Step;

typedef struct {
    Connection *connection; ///< NULL if the place is free.
    uint32_t number;
    Step step;
    uint32_t headers;
    uint64_t body;
    char options[2048];
    int64_t due[2]; ///< When the verdicts after the head and at the end are sent.
    int gathers;
    uint64_t cleared;
    int64_t clear_at; ///< When everything is cleared that had to wait.
    uint64_t clear_limit; ///< What had come then.
    uint32_t crc;
    char tail[256]; ///< The last bytes of the body, for a text that begins in one piece and ends in the next.
    size_t tail_length;
    int is_early; ///< The verdict came before the end.
    int has_rested;
    int64_t room_at; ///< When there is room for everything.
    int64_t tell_at; ///< When the module hears again that the request waits.
    uint64_t room;
} Session;

static Mode mode;
static long mode_value;
static int64_t began_at;
static Connection connections[MAX_CONNECTIONS];
static Session sessions[MAX_SESSIONS];
static unsigned int last_number;
static int is_due; ///< A verdict does not wait until the ring is empty.

/// The message that is read at the moment.
static unsigned char message[OBSERVER_MAX_RECORD];
static size_t message_length;
static size_t message_at;

static void
fail(const char *format, ...)
{
    va_list arguments;

    fflush(stdout);
    va_start(arguments, format);
    fprintf(stderr, "peer: ");
    vfprintf(stderr, format, arguments);
    fprintf(stderr, "\n");
    va_end(arguments);
    exit(1);
}

static uint32_t
add_crc(uint32_t crc, const unsigned char *bytes, size_t length)
{
    static uint32_t table[256];
    uint32_t i;
    int bit;

    if (table[1] == 0) {
        for (i = 0; i < 256; i++) {
            for (table[i] = i, bit = 0; bit < 8; bit++) table[i] = (table[i] >> 1) ^ (0xEDB88320u & (0u - (table[i] & 1u)));
        }
    }
    for (; length > 0; bytes++, length--) crc = table[(crc ^ *bytes) & 0xFF] ^ (crc >> 8);
    return crc;
}

static int64_t
now(void)
{
    struct timespec time;

    clock_gettime(CLOCK_MONOTONIC, &time);
    return (int64_t)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

static uint64_t
number(unsigned int bytes)
{
    uint64_t value = 0;
    unsigned int i;

    if (bytes > message_length - message_at) fail("a message ends too early");
    for (i = 0; i < bytes; i++) value |= (uint64_t)message[message_at + i] << (8 * i);
    message_at += bytes;
    return value;
}

static void
print_number(const char *name, unsigned int bytes)
{
    printf(" %s=%llu", name, (unsigned long long)number(bytes));
}

static void
print_bytes(const unsigned char *bytes, size_t length)
{
    for (; length > 0; bytes++, length--) {
        if (*bytes > ' ' && *bytes < 0x7F && *bytes != '%' && *bytes != '=') {
            putchar(*bytes);
        } else {
            printf("%%%02X", *bytes);
        }
    }
}

/// A text with its length in front. Returns where it begins.
static const unsigned char *
print_text(size_t *length)
{
    const unsigned char *text;

    *length = (size_t)number(2);
    if (*length > message_length - message_at) fail("a text is longer than its message");
    text = message + message_at;
    message_at += *length;
    print_bytes(text, *length);
    return text;
}

static void
print_field(const char *name)
{
    size_t length;

    printf(" %s=", name);
    print_text(&length);
}

static uint32_t
bits(uint32_t allowed)
{
    uint32_t value = (uint32_t)number(1);

    if ((value & ~allowed) != 0) fail("the flags %u are not all known", value);
    return value;
}

static Session *
find_session(const Connection *connection, uint32_t session)
{
    int i;

    for (i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].connection == connection && sessions[i].number == session) return &sessions[i];
    }
    return NULL;
}

static Session *
new_session(Connection *connection, uint32_t session)
{
    int i;

    if (session == 0 || find_session(connection, session) != NULL) fail("the session %u is not new", session);
    for (i = 0; i < MAX_SESSIONS && sessions[i].connection != NULL; i++) continue;
    if (i == MAX_SESSIONS) fail("there are too many sessions at the same time");
    memset(&sessions[i], 0, sizeof(sessions[i]));
    sessions[i].connection = connection;
    sessions[i].number = session;
    sessions[i].due[0] = sessions[i].due[1] = sessions[i].clear_at = NEVER;
    sessions[i].room_at = sessions[i].tell_at = NEVER;
    sessions[i].room = DECIDER_ROOM_KIB * 1024;
    sessions[i].crc = 0xFFFFFFFFu;
    return &sessions[i];
}

/// Copies the value of an option to out and decodes %XX. Returns its length, or -1 if it is not there.
static int
option(const Session *session, const char *name, char *out, size_t size)
{
    const char *at = session->options;
    size_t length = strlen(name);
    size_t n = 0;
    unsigned int byte;

    while (*at != '\0') {
        while (*at == ' ' || *at == ';') at++;
        if (strncmp(at, name, length) == 0 && at[length] == '=') {
            for (at += length + 1; *at != '\0' && *at != ';' && n + 1 < size; at++) {
                if (*at == '%' && sscanf(at + 1, "%2x", &byte) == 1) {
                    out[n++] = (char)byte;
                    at += 2;
                } else {
                    out[n++] = *at;
                }
            }
            out[n] = '\0';
            return (int)n;
        }
        while (*at != '\0' && *at != ';') at++;
    }
    return -1;
}

static long
option_number(const Session *session, const char *name, long otherwise)
{
    char value[32];

    return option(session, name, value, sizeof(value)) < 0 ? otherwise : atol(value);
}

static int
option_is(const Session *session, const char *name, const char *expected)
{
    char value[32];

    return option(session, name, value, sizeof(value)) >= 0 && strcmp(value, expected) == 0;
}

static void
print_start(int64_t at, const Connection *connection, uint32_t session, uint32_t kind)
{
    printf("%lld %u %u %x", (long long)at, connection->number, session, kind);
}

/// Writes a message to the module and wakes it. Returns 0 if there is no room.
static int
write_back(Connection *connection, const unsigned char *bytes, size_t length)
{
    const char *fragment = (const char *)bytes;
    uint16_t size = (uint16_t)length;
    ObserverResult result = observer_ring_write(&connection->to_module, &fragment, &size, 1);

    if (result == OBSERVER_FULL) return 0;
    if (result != OBSERVER_WRITTEN) fail("the way back does not take a message");
    send(connection->fd, "", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    return 1;
}

static unsigned char *
put(unsigned char *out, uint64_t value, unsigned int bytes)
{
    for (; bytes > 0; bytes--, value >>= 8) *out++ = (unsigned char)value;
    return out;
}

/// Makes a verdict without texts. Returns its length.
static size_t
make_verdict(unsigned char out[DECIDER_MAX_VERDICT], uint32_t session, int step, int verdict, uint64_t cleared)
{
    unsigned char *at = put(out, 0x9001, 2);

    at = put(at, session, 4);
    at = put(at, (uint64_t)step, 1);
    at = put(at, (uint64_t)verdict, 1);
    memset(at, 0, 48);
    memcpy(out + 14, "00000000-0000-4000-8000-000000000000", 36);
    put(out + 56, cleared, 8);
    return 64;
}

static int
send_verdict(const Session *session, int step, int verdict)
{
    static const char *const names[] = { "title", "text", "location" };
    static const size_t limits[] = { 255, 1024, 512 };
    unsigned char out[DECIDER_MAX_VERDICT];
    char value[2048];
    char id[37];
    size_t length = make_verdict(out, session->number, step, verdict, 0);
    int64_t at;
    int n;
    int i;

    if (verdict == DECIDER_BLOCK) {
        put(out + 8, (uint64_t)option_number(session, "status", 403), 2);
        put(out + 10, (uint64_t)option_number(session, "form", 0), 1);
        put(out + 11, (uint64_t)option_number(session, "flags", 1), 1);
        put(out + 12, (uint64_t)option_number(session, "retry", 0), 2);
        for (i = 0; i < 3; i++) {
            n = option(session, names[i], value, sizeof(value));
            if (n < 0) n = 0;
            if ((size_t)n > limits[i]) fail("the text %s is too long", names[i]);
            memcpy(out + length, value, (size_t)n);
            put(out + 50 + 2 * i, (uint64_t)n, 2);
            length += (size_t)n;
        }
    }
    snprintf(id, sizeof(id), "%08x-0000-4000-8000-%012x", session->connection->number, session->number);
    memcpy(out + 14, id, 36);
    // The other side can go on before the line is written
    at = now();
    if (!write_back(session->connection, out, length)) return 0;
    print_start(at, session->connection, session->number, 0x9001);
    printf(" step=%d verdict=%d id=%s\n", step, verdict, id);
    return 1;
}

/// Says how many bytes of the body there is room for.
static void
send_room(Session *session, uint64_t room)
{
    unsigned char out[DECIDER_MAX_VERDICT];
    size_t length = make_verdict(out, session->number, DECIDER_STEP_ROOM, DECIDER_CONTINUE, room);
    int64_t at = now();

    if (!write_back(session->connection, out, length)) return;
    session->room = room;
    print_start(at, session->connection, session->number, 0x9001);
    printf(" step=4 verdict=0 room=%llu\n", (unsigned long long)room);
}

/// Makes room as the options say. Returns the milliseconds until the next time.
static int64_t
make_room(Session *session)
{
    long tell = option_number(session, "tell", 0);
    int64_t next;

    if (session->room_at <= now()) {
        session->room_at = NEVER;
        send_room(session, UINT64_MAX);
    }
    if (session->tell_at <= now()) {
        session->tell_at = now() + tell;
        send_room(session, session->room);
    }
    next = session->room_at < session->tell_at ? session->room_at : session->tell_at;
    return next == NEVER ? NEVER : next - now();
}

/// Sends what is not allowed before the verdict, or what has no effect. Returns if the verdict still follows.
static int
send_bad(const Session *session)
{
    unsigned char out[DECIDER_MAX_VERDICT];
    char name[32];
    size_t length;

    if (option(session, "bad", name, sizeof(name)) < 0 || strcmp(name, "cleared-back") == 0) return 1;
    length = make_verdict(out, session->number, DECIDER_STEP_HEAD, DECIDER_CONTINUE, 0);
    if (strcmp(name, "short") == 0) {
        write_back(session->connection, out, length - 1);
    } else if (strcmp(name, "kind") == 0) {
        out[0] = 2;
        write_back(session->connection, out, length);
    } else if (strcmp(name, "twice") == 0) {
        write_back(session->connection, out, length);
        write_back(session->connection, out, length);
    } else if (strcmp(name, "cleared-first") == 0) {
        length = make_verdict(out, session->number, DECIDER_STEP_CLEARED, DECIDER_CONTINUE, 0);
        write_back(session->connection, out, length);
    } else if (strcmp(name, "cleared-too-much") == 0) {
        write_back(session->connection, out, length);
        length = make_verdict(out, session->number, DECIDER_STEP_CLEARED, DECIDER_CONTINUE, 1);
        write_back(session->connection, out, length);
    } else if (strcmp(name, "room-back") == 0) {
        write_back(session->connection, out, length);
        length = make_verdict(out, session->number, DECIDER_STEP_ROOM, DECIDER_CONTINUE, DECIDER_ROOM_KIB * 1024 - 1);
        write_back(session->connection, out, length);
    } else if (strcmp(name, "position") == 0) {
        __atomic_store_n((uint16_t *)(void *)((char *)session->connection->back + 76), 65535, __ATOMIC_RELEASE);
        send(session->connection->fd, "", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    } else if (strcmp(name, "unknown-session") == 0) {
        length = make_verdict(out, session->number + 100000, DECIDER_STEP_HEAD, DECIDER_PASS, 0);
        write_back(session->connection, out, length);
        return 1; // it has no effect
    } else {
        fail("the name %s is not known", name);
    }
    fprintf(stderr, "connection %u got %s\n", session->connection->number, name);
    return 0;
}

/// Whether so many requests wait or have waited.
static int
is_gathered(long wanted)
{
    static int most;
    int count = 0;
    int i;

    for (i = 0; i < MAX_SESSIONS; i++) count += sessions[i].connection != NULL && sessions[i].gathers;
    if (count > most) most = count;
    return most >= wanted;
}

/// Decides when the verdict of a step is sent.
static void
plan(Session *session, int end)
{
    int64_t wait = option_number(session, "wait", 0);

    if (mode == SILENT) return;
    if (!end) {
        if (option_is(session, "head", "none")) return;
        session->gathers = option_number(session, "gather", 0) > 0;
        session->due[0] = now() + wait;
    } else if (session->options[0] != '\0' &&
        !session->is_early && (option_is(session, "head", "go") || option_is(session, "head", "none")) && !option_is(session, "end", "none")) {
        session->due[1] = now() + (option_is(session, "head", "none") ? wait : option_number(session, "later", 0));
    }
}

/// Clears more of the body, if there is more.
static void
clear_body(Session *session)
{
    unsigned char out[DECIDER_MAX_VERDICT];
    uint64_t limit = (uint64_t)option_number(session, "clear", -1);
    uint64_t cleared = session->body;
    size_t length;

    if (session->due[0] != NEVER || session->is_early || mode == SILENT) return;
    if (session->clear_at <= now() && session->clear_limit == 0) session->clear_limit = session->body;
    if (session->clear_limit > limit) limit = session->clear_limit;
    if (cleared > limit) cleared = limit;
    if (cleared <= session->cleared) return;
    length = make_verdict(out, session->number, DECIDER_STEP_CLEARED, DECIDER_CONTINUE, cleared);
    if (!write_back(session->connection, out, length)) return;
    session->cleared = cleared;
    if (option_is(session, "bad", "cleared-back")) {
        length = make_verdict(out, session->number, DECIDER_STEP_CLEARED, DECIDER_CONTINUE, cleared - 1);
        write_back(session->connection, out, length);
        fprintf(stderr, "connection %u got cleared-back\n", session->connection->number);
    }
}

/// Takes a piece of the body, and decides if the options want it. Returns 0 if the connection has to end.
static int
take_piece(Session *session, const unsigned char *bytes, size_t length)
{
    char wanted[256];
    char both[2 * sizeof(session->tail)];
    int text = option(session, "find", wanted, sizeof(wanted));
    long at = option_number(session, "at", 0);
    long leave = option_number(session, "leave", 0);
    int is_found = 0;
    size_t n;

    session->body += length;
    if (option_number(session, "sum", 1) != 0) session->crc = add_crc(session->crc, bytes, length);
    if (text > 0) {
        n = length < sizeof(session->tail) ? length : sizeof(session->tail);
        memcpy(both, session->tail, session->tail_length);
        memcpy(both + session->tail_length, bytes, n);
        is_found = memmem(both, session->tail_length + n, wanted, (size_t)text) != NULL ||
            memmem(bytes, length, wanted, (size_t)text) != NULL;
        if (n < sizeof(session->tail)) {
            // A short piece only makes the end longer
            size_t whole = session->tail_length + n;
            size_t kept = whole < sizeof(session->tail) ? whole : sizeof(session->tail);

            memcpy(session->tail, both + whole - kept, kept);
            session->tail_length = kept;
        } else {
            memcpy(session->tail, bytes + length - n, n);
            session->tail_length = n;
        }
    }
    if (is_found && !session->is_early) {
        snprintf(session->options + strlen(session->options), sizeof(session->options) - strlen(session->options), "; early=block");
        session->is_early = 1;
        session->due[1] = now();
        is_due = 1;
    }
    if (option_number(session, "early", -1) != -1 && !session->is_early && session->body >= (uint64_t)at) {
        session->is_early = 1;
        session->due[1] = now() + option_number(session, "later", 0);
        is_due = 1;
    }
    if (option_number(session, "rest", 0) > 0 && !session->has_rested && session->body >= (uint64_t)at) {
        session->has_rested = 1;
        session->connection->read_from = now() + option_number(session, "rest", 0);
    }
    if (session->clear_at == NEVER && option_number(session, "more", 0) > 0) {
        session->clear_at = now() + option_number(session, "more", 0);
    }
    return leave == 0 || session->body < (uint64_t)leave;
}

/// Sends the verdicts whose time has come. Returns the milliseconds until the next one.
static int
send_due(void)
{
    int64_t time = now();
    int64_t next = 50;
    int i;

    for (i = 0; i < MAX_SESSIONS; i++) {
        Session *session = &sessions[i];
        int end = session->due[0] == NEVER;
        int verdict = DECIDER_PASS;

        if (session->connection == NULL) continue;
        clear_body(session);
        if (make_room(session) < next) next = 1;
        if (session->due[end] == NEVER) continue;
        if (session->gathers && !is_gathered(option_number(session, "gather", 0))) continue;
        if (session->due[end] > time) {
            if (session->due[end] - time < next) next = session->due[end] - time;
            continue;
        }
        if (!send_bad(session)) {
            session->due[0] = session->due[1] = NEVER;
            continue;
        }
        if (option_is(session, session->is_early ? "early" : end ? "end" : "head", "block")) verdict = DECIDER_BLOCK;
        if (!end && option_is(session, "head", "go")) verdict = DECIDER_CONTINUE;
        if (!send_verdict(session, end ? DECIDER_STEP_END : DECIDER_STEP_HEAD, verdict)) {
            next = 1;
            continue;
        }
        session->due[end] = NEVER;
        if (verdict == DECIDER_CONTINUE && mode != OLDER) {
            session->room_at = now() + option_number(session, "room-after", 0);
            if (option_number(session, "tell", 0) > 0) session->tell_at = now();
            if (option_number(session, "room", 0) > 0) send_room(session, (uint64_t)option_number(session, "room", 0));
            make_room(session);
        } else {
            session->room_at = session->tell_at = NEVER;
        }
        if (session->due[1] != NEVER) next = 0;
    }
    return (int)next;
}

static void
read_headers(Session *session)
{
    uint32_t last = bits(1);
    uint32_t first = (uint32_t)number(1);
    uint32_t count = 0;
    size_t name_length;
    size_t length;
    const unsigned char *name;
    const unsigned char *value;

    printf(" last=%u first=%u", last, first);
    if (session->step != STARTED || first != session->headers % 256) fail("a packet of headers is not in its place");
    for (; message_at < message_length; count++) {
        if (count == 10) fail("there are more than 10 headers");
        printf(" header=");
        name = print_text(&name_length);
        putchar(':');
        value = print_text(&length);
        if (name_length == 6 && strncasecmp((const char *)name, "x-peer", 6) == 0) {
            if (length >= sizeof(session->options)) fail("X-Peer is too long");
            memcpy(session->options, value, length);
            session->options[length] = '\0';
        }
    }
    if (count > 1 && message_length > 32768) fail("a packet with %u headers has %zu bytes", count, message_length);
    session->headers += count;
    if (last) {
        session->step = HEADERS_END;
        plan(session, 0);
    }
}

/// Checks the whole message, writes its line and does what it says.
static void
take_message(Connection *connection)
{
    static const char *const counters[] = {
        "sessions", "passed", "blocked", "down_connect", "down_lost", "down_full", "down_timeout", "refused_length",
        "aborted", "open"
    };
    static const char *const fields[] = {
        "protocol", "method", "host", "listening_address", "listening_port", "uri", "client_address", "client_port",
        "parsed_host", "parsed_uri", "tag"
    };
    Session *session = NULL;
    size_t length;
    uint32_t kind;
    uint32_t session_number;
    uint32_t value;
    unsigned int i;

    message_at = 0;
    kind = (uint32_t)number(2);
    session_number = (uint32_t)number(4);
    print_start(now(), connection, session_number, kind);
    if (kind == 0x8005) {
        session = new_session(connection, session_number);
    } else if (kind != 0x8006) {
        session = find_session(connection, session_number);
        if (session == NULL) fail("the message %x is about the session %u, which is not there", kind, session_number);
    } else if (session_number != 0) {
        fail("the counters have the session %u", session_number);
    }

    switch (kind) {
        case 0x8005: {
            uint32_t flags = bits(7);

            printf(" flags=%u", flags & 3);
            for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
                if (i == 4 || i == 7) print_number(fields[i], 2); else print_field(fields[i]);
            }
            if (flags & 4) {
                value = (uint32_t)number(1);
                if (value == 0 || value > 16 || mode == NO_PATHS || mode == OLDER) fail("there are %u earlier paths", value);
                for (i = 0; i < value; i++) {
                    printf(" earlier=%u:", bits(3));
                    print_text(&length);
                }
            }
            break;
        }
        case 1: {
            read_headers(session);
            break;
        }
        case 2: {
            if (session->step != HEADERS_END) fail("a piece of the body is not in its place");
            if (bits(0) != 0 || number(1) != 0) fail("a piece has a mark or a number");
            printf(" length=%zu", message_length - message_at);
            if (!take_piece(session, message + message_at, message_length - message_at)) connection->leaves = 1;
            message_at = message_length;
            break;
        }
        case 0x8004: {
            uint64_t bytes = number(8);

            printf(" bytes=%llu crc=%u", (unsigned long long)bytes, ~session->crc);
            if (session->step != HEADERS_END || bytes != session->body) fail("the end is not right");
            session->step = ENDED;
            plan(session, 1);
            break;
        }
        case 0x8002: {
            value = bits(2 | 4 | 16);
            printf(" flags=%u", value);
            if (((value & 4) != 0) != (session->step == ENDED)) fail("done has the flags %u", value);
            value = (uint32_t)number(2);
            if (value > 2) fail("done has the verdict %u", value);
            printf(" verdict=%u", value);
            print_number("status", 2);
            session->connection = NULL;
            break;
        }
        case 0x8006: {
            for (i = 0; i < sizeof(counters) / sizeof(counters[0]); i++) print_number(counters[i], 8);
            break;
        }
        default: fail("the kind %x is not known", kind);
    }
    if (message_at != message_length) fail("a message of the kind %x is too long", kind);
    putchar('\n');
}

static void
end_connection(Connection *connection, const char *side)
{
    int i;

    fflush(stdout); // the messages are there before this line
    fprintf(stderr, "connection %u ended by %s\n", connection->number, side);
    for (i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].connection == connection) sessions[i].connection = NULL;
    }
    if (connection->there != NULL) munmap(connection->there, OBSERVER_BYTES);
    if (connection->back != NULL) munmap(connection->back, DECIDER_BYTES);
    close(connection->fd);
    memset(connection, 0, sizeof(*connection));
    connection->fd = -1;
}

/// Reads everything that is there. Returns 0 if this side ended the connection.
static int
read_all(Connection *connection)
{
    int count = 0;
    int result;

    if (connection->there == NULL) return 1;
    if (connection->read_from > now()) {
        if (now() - connection->shown_at >= 100) {
            unsigned char out[DECIDER_MAX_VERDICT];
            size_t length = make_verdict(out, 0xFFFFFFFFu, DECIDER_STEP_HEAD, DECIDER_PASS, 0);

            write_back(connection, out, length);
            connection->shown_at = now();
        }
        return 1;
    }
    while ((result = decider_ring_read(&connection->from_module, message, sizeof(message), &message_length)) == 1) {
        take_message(connection);
        // Also what is cleared goes out while messages come without an end
        if (is_due || ++count % 64 == 0) send_due();
        is_due = 0;
        if (connection->read_from > now()) return 1;
        if (connection->leaves || (mode == CLOSE && ++connection->messages == (unsigned int)mode_value)) {
            end_connection(connection, "the peer");
            return 0;
        }
    }
    if (result < 0) fail("the ring of the module is not valid");
    return 1;
}

/// Makes a ring. The first side that writes or reads it is this one.
static int
make_ring(uint32_t bytes, uint16_t segments, void **mapped)
{
    int memory = memfd_create("decider", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    unsigned char *base;
    int i;

    if (memory < 0 || posix_fallocate(memory, 0, bytes + 1) != 0) fail("the memory cannot be made");
    base = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, memory, 0);
    if (base == MAP_FAILED) fail("mmap: %s", strerror(errno));
    memset(base + 64, 0xFF, 8);
    put(base + 72, bytes, 4);
    put(base + 80, segments, 2);
    for (i = 0; i < segments; i++) put(base + 82 + 2 * i, EMPTY, 2);
    if (fcntl(memory, F_ADD_SEALS, ALL_SEALS) != 0) fail("the seals: %s", strerror(errno));
    *mapped = base;
    return memory;
}

/// Sends bytes that only wake the other side, faster than it reads them.
static void *
chat(void *argument)
{
    static const char bytes[65536];
    int fd = (int)(intptr_t)argument;
    int64_t end = now() + mode_value;

    while (now() < end && send(fd, bytes, sizeof(bytes), MSG_NOSIGNAL) > 0) continue;
    fprintf(stderr, "the pause begins\n");
    return NULL;
}

static void
answer_greeting(Connection *connection)
{
    unsigned char ready[28] = { 'O', 'A', 'S', 'R', 2, 0, 0, 0, 0x00, 0x02, 0x00, 0x10, 0x52, 0x10, 0x20, 0x00, 128 };
    unsigned char refused[16] = { 'O', 'A', 'S', 'R', 2, 0, 4 };
    int descriptors[2];
    int count = mode == ONE_DESCRIPTOR ? 1 : 2;
    int is_split = mode == SLOW_GREETING || mode == TWO_PARTS || mode == MORE_DESCRIPTORS;
    struct iovec part = { ready, is_split ? 10 : sizeof(ready) };
    union { struct cmsghdr header; char bytes[CMSG_SPACE(2 * sizeof(int))]; } control;
    struct msghdr data = { .msg_iov = &part, .msg_iovlen = 1 };
    struct cmsghdr *header;

    connection->answer_at = NEVER;
    if (mode == OLD || (mode == OLDER && connection->room_kib != 0) ||
        (mode == NO_PATHS && connection->room_kib != DECIDER_ROOM_KIB) || (mode == LATER && now() - began_at < 3000)) {
        if (mode == OLD) refused[4] = refused[6] = 1;
        if (mode == OLDER || mode == NO_PATHS) refused[6] = DECIDER_WRONG_NUMBER;
        send(connection->fd, refused, sizeof(refused), MSG_NOSIGNAL);
        end_connection(connection, "the peer");
        return;
    }
    put(ready + 20, DECIDER_BYTES, 4);
    descriptors[0] = make_ring(OBSERVER_BYTES, OBSERVER_SEGMENTS, &connection->there);
    descriptors[1] = make_ring(DECIDER_BYTES, DECIDER_SEGMENTS, &connection->back);
    if (decider_ring_init(&connection->from_module, connection->there, OBSERVER_BYTES, OBSERVER_SEGMENTS) != 0 ||
        observer_ring_init(&connection->to_module, connection->back, DECIDER_BYTES, DECIDER_SEGMENTS) != 0) {
        fail("the rings are not right");
    }

    memset(&control, 0, sizeof(control));
    data.msg_control = &control;
    data.msg_controllen = CMSG_SPACE(count * sizeof(int));
    header = CMSG_FIRSTHDR(&data);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(count * sizeof(int));
    memcpy(CMSG_DATA(header), descriptors, count * sizeof(int));
    if (sendmsg(connection->fd, &data, MSG_NOSIGNAL) != (ssize_t)part.iov_len) {
        fprintf(stderr, "connection %u: the answer was not sent\n", connection->number);
    }
    if (is_split) {
        if (mode == SLOW_GREETING) usleep(100 * 1000);
        part = (struct iovec) { ready + part.iov_len, sizeof(ready) - part.iov_len };
        if (mode != MORE_DESCRIPTORS) data.msg_controllen = 0;
        sendmsg(connection->fd, &data, MSG_NOSIGNAL);
    }
    close(descriptors[0]);
    close(descriptors[1]);
    if (mode == STOP) connection->read_from = now() + mode_value;
    for (count = 0; mode == CHATTY && count < 3; count++) {
        pthread_t thread;

        if (pthread_create(&thread, NULL, chat, (void *)(intptr_t)connection->fd) != 0) fail("there is no thread");
    }
}

/// Takes the greeting, or what comes to wake this side. Returns 0 if the connection has ended.
static int
receive(Connection *connection)
{
    unsigned char bytes[4096];
    unsigned char expected[32];
    uint32_t fields[2];
    uint32_t ids[3];
    uint32_t timeout;
    ssize_t n;

    if (connection->greeted == sizeof(connection->greeting)) {
        n = recv(connection->fd, bytes, sizeof(bytes), MSG_DONTWAIT);
        return n > 0 || (n < 0 && errno == EAGAIN);
    }
    n = recv(connection->fd, connection->greeting + connection->greeted,
        sizeof(connection->greeting) - connection->greeted, MSG_DONTWAIT);
    if (n < 0 && errno == EAGAIN) return 1;
    if (n <= 0) return 0;
    connection->greeted += (unsigned int)n;
    if (connection->greeted < sizeof(connection->greeting)) return 1;

    fields[0] = connection->greeting[6] | (unsigned int)connection->greeting[7] << 8;
    fields[1] = connection->greeting[8] | (unsigned int)connection->greeting[9] << 8;
    memcpy(ids, connection->greeting + 12, sizeof(ids));
    memcpy(&timeout, connection->greeting + 28, sizeof(timeout));
    connection->room_kib = connection->greeting[26] | (unsigned int)connection->greeting[27] << 8;
    if (connection->room_kib != (DECIDER_ROOM_KIB | DECIDER_EARLIER_PATHS) && mode != OLDER && mode != NO_PATHS) {
        fail("the greeting has no room for a body, or no paths");
    }
    decider_hello(expected, (uint16_t)fields[0], (uint16_t)fields[1], ids[0], ids[1], ids[2], (uint16_t)connection->room_kib, timeout);
    if (memcmp(expected, connection->greeting, sizeof(expected)) != 0) fail("the greeting is not valid");
    fprintf(stderr, "connection %u began worker=%u workers=%u pid=%u timeout=%u\n",
        connection->number, fields[0], fields[1], ids[0], timeout);
    connection->answer_at = now() + (mode == SLOW_GREETING ? 1500 : 0);
    return 1;
}

static void
take_connection(int listener)
{
    int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
    int i;

    if (fd < 0) return;
    for (i = 0; i < MAX_CONNECTIONS && connections[i].fd >= 0; i++) continue;
    if (i == MAX_CONNECTIONS) fail("there are too many connections at the same time");
    connections[i].fd = fd;
    connections[i].number = ++last_number;
    connections[i].answer_at = NEVER;
}

static int
listen_at(const char *path)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

    if (strlen(path) >= sizeof(address.sun_path)) fail("the path %s is too long", path);
    memcpy(address.sun_path, path, strlen(path) + 1);
    unlink(path);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        chmod(path, 0666) != 0 || listen(listener, 64) != 0) {
        fail("the socket: %s", strerror(errno));
    }
    return listener;
}

int
main(int argc, char **argv)
{
    struct pollfd polled[MAX_CONNECTIONS + 2];
    const char *value;
    int listener;
    int other = -1;
    int wait = 50;
    int i;

    if (argc != 3 && argc != 4) {
        fprintf(stderr, "usage: peer MODE SOCKET [SOCKET2]\n");
        return 2;
    }
    value = strchr(argv[1], '=');
    if (value != NULL) mode_value = atol(value + 1);
    while (mode < MODES && (strncmp(argv[1], mode_names[mode], strcspn(argv[1], "=")) != 0)) mode++;
    if (mode == MODES) fail("the mode %s is not known", argv[1]);
    for (i = 0; i < MAX_CONNECTIONS; i++) connections[i].fd = -1;
    began_at = now();
    listener = listen_at(argv[2]);
    if (argc == 4) other = listen_at(argv[3]);
    fprintf(stderr, "ready\n");

    while (1) {
        polled[MAX_CONNECTIONS] = (struct pollfd) { listener, POLLIN, 0 };
        polled[MAX_CONNECTIONS + 1] = (struct pollfd) { other, POLLIN, 0 };
        for (i = 0; i < MAX_CONNECTIONS; i++) polled[i] = (struct pollfd) { connections[i].fd, POLLIN, 0 };
        if (poll(polled, MAX_CONNECTIONS + 2, wait) < 0) fail("poll: %s", strerror(errno));
        for (i = 0; i < MAX_CONNECTIONS; i++) {
            int stands;

            if (connections[i].fd < 0) continue;
            stands = polled[i].revents == 0 || receive(&connections[i]);
            // What is in the ring can still be read after the end of the connection
            if (!stands) connections[i].read_from = 0;
            if (!read_all(&connections[i])) continue;
            if (!stands) {
                end_connection(&connections[i], "the module");
            } else if (connections[i].answer_at <= now()) {
                answer_greeting(&connections[i]);
            }
        }
        wait = send_due();
        fflush(stdout);
        if (polled[MAX_CONNECTIONS].revents != 0) take_connection(listener);
        if (polled[MAX_CONNECTIONS + 1].revents != 0) {
            int fd = accept4(other, NULL, NULL, SOCK_CLOEXEC);

            if (fd >= 0) {
                fprintf(stderr, "a connection to the other socket\n");
                close(fd);
            }
        }
    }
}
