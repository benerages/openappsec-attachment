// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file peer.c
/// @brief The other side of the observer for the tests, in place of oas-agent.
///
/// peer MODE SOCKET
/// Writes one line to stdout for each message: number of the connection, session, kind in hexadecimal, fields as
/// name=value. Lines about the connections go to stderr. Ends with 1 if a message or a greeting is not valid.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "../../ngx_cp_observer_ring.h"

#define PAGE 4096u
#define SEGMENT 4096u
#define EMPTY 0xFFFEu
#define FURTHER 0xFFFDu
#define FILE_BYTES (OBSERVER_BYTES + 1)
#define MAX_CONNECTIONS 64
#define HOLE_OFFSET (300u * PAGE)
#define ALL_SEALS (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)

typedef enum {
    MODE_READ, MODE_SLOW, MODE_STOP, MODE_BAD_POSITION, MODE_CLOSE, MODE_SHORT_ANSWER, MODE_NO_DESCRIPTOR,
    MODE_TWO_DESCRIPTORS, MODE_UNSEALED, MODE_SMALL, MODE_HUGE_PAGES, MODE_HOLE, MODE_HOLE_LATER, MODES
} Mode;

static const char *const mode_names[MODES] = {
    "read", "slow", "stop", "bad-position", "close", "short-answer", "no-descriptor",
    "two-descriptors", "unsealed", "small", "huge-pages", "hole", "hole-later"
};

typedef struct {
    int fd;
    unsigned int number;
    unsigned int greeted; ///< Bytes of the greeting that have arrived.
    unsigned int messages;
    unsigned char greeting[24];
    unsigned char *base; ///< NULL if there is no ring that this side reads.
    uint32_t read_pos;
    int left_alone; ///< This side does not read any more.
} Connection;

static Mode mode;
static Connection connections[MAX_CONNECTIONS];
static unsigned int last_number;

/// The message that is read at the moment.
static unsigned char message[OBSERVER_MAX_RECORD];
static uint32_t message_length;
static uint32_t message_at;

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
print_text(uint32_t length)
{
    uint32_t i;

    if (length > message_length - message_at) fail("a text is longer than its message");
    for (i = 0; i < length; i++) {
        unsigned char c = message[message_at + i];

        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            (c != 0 && strchr("-._/:", c) != NULL)) {
            putchar(c);
        } else {
            printf("%%%02X", c);
        }
    }
    message_at += length;
}

static void
print_field(const char *name)
{
    printf(" %s=", name);
    print_text((uint32_t)number(2));
}

/// CRC-32 of the rest of the message, as zlib.crc32 of Python.
static uint32_t
rest_crc(void)
{
    uint32_t crc = 0xFFFFFFFFu;
    uint32_t i;
    unsigned int bit;

    for (i = message_at; i < message_length; i++) {
        crc ^= message[i];
        for (bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static uint32_t
flag(void)
{
    uint32_t value = (uint32_t)number(1);

    if (value > 1) fail("a flag is %u", value);
    return value;
}

static void
print_verdict(void)
{
    uint32_t verdict = (uint32_t)number(2);

    if (verdict > 2 && verdict != 6 && verdict != 8) fail("the verdict %u is not known", verdict);
    printf(" verdict=%u", verdict);
}

/// Checks the whole message and writes its line.
static void
print_message(const Connection *connection)
{
    static const char *const counters[] = {
        "sessions", "written", "unobserved", "dropped", "unsent", "transparent"
    };
    uint32_t kind;
    uint32_t session;
    uint32_t value;
    unsigned int i;

    message_at = 0;
    kind = (uint32_t)number(2);
    session = (uint32_t)number(4);
    if ((session == 0) != (kind == 0x8003)) fail("the kind %x has the session %u", kind, session);
    printf("%u %u %x", connection->number, session, kind);

    switch (kind) {
        case 0: {
            print_field("protocol");
            print_field("method");
            print_field("host");
            print_field("listening_address");
            print_number("listening_port", 2);
            print_field("uri");
            print_field("client_address");
            print_number("client_port", 2);
            print_field("parsed_host");
            print_field("parsed_uri");
            print_field("tag");
            break;
        }
        case 1: {
            value = flag();
            printf(" last=%u", value);
            print_number("first", 1);
            for (i = 0; message_at < message_length; i++) {
                if (i == 10) fail("there are more than 10 headers");
                print_field("header");
                putchar(':');
                print_text((uint32_t)number(2));
            }
            break;
        }
        case 2: {
            value = flag();
            printf(" last=%u", value);
            print_number("number", 1);
            printf(" length=%u crc=%u", message_length - message_at, rest_crc());
            message_at = message_length;
            break;
        }
        case 3: break;
        case 0x8001: {
            print_verdict();
            print_number("wait_us", 4);
            print_number("at_ns", 8);
            value = (uint32_t)number(1);
            if (value > 64) fail("an id has %u bytes", value);
            printf(" id=");
            print_text(value);
            break;
        }
        case 0x8002: {
            value = (uint32_t)number(1);
            if ((value & ~0x3Fu) != 0) fail("the flags are %u", value);
            printf(" flags=%u", value);
            print_verdict();
            print_number("status", 2);
            break;
        }
        case 0x8003: {
            for (i = 0; i < 6; i++) print_number(counters[i], 8);
            break;
        }
        default: fail("the kind %x is not known", kind);
    }
    if (message_at != message_length) fail("a message of the kind %x is too long", kind);
    putchar('\n');
    fflush(stdout);
}

static uint16_t *
field(const Connection *connection, uint32_t offset)
{
    return (uint16_t *)(void *)(connection->base + offset);
}

static uint16_t *
value_of(const Connection *connection, uint32_t segment)
{
    return field(connection, 82 + 2 * segment);
}

/// Reads one message out of the ring. Returns 0 if there is none.
static int
read_message(Connection *connection)
{
    uint32_t r = connection->read_pos;
    uint32_t w = __atomic_load_n(field(connection, 76), __ATOMIC_ACQUIRE);
    uint32_t at = r;
    uint32_t n;
    uint32_t i;

    if (w >= OBSERVER_SEGMENTS) fail("the position of the writer is %u", w);
    if (w == r) return 0;
    if (*value_of(connection, r) == FURTHER && w < r) {
        if (w == 0) fail("nothing follows after the segments that are left out");
        for (i = r; i < OBSERVER_SEGMENTS; i++) {
            if (*value_of(connection, i) != FURTHER) fail("a segment that is left out has another value");
        }
        at = 0;
    }
    message_length = *value_of(connection, at);
    if (message_length == 0 || message_length > OBSERVER_MAX_RECORD) fail("a message has the length %u", message_length);
    n = (message_length + SEGMENT - 1) / SEGMENT;
    if (n > (w > at ? w - at : OBSERVER_SEGMENTS - at)) fail("a message is longer than what is written");
    for (i = 1; i < n; i++) {
        if (*value_of(connection, at + i) != FURTHER) fail("a further segment has another value");
    }
    memcpy(message, connection->base + 4178 + (size_t)at * SEGMENT, message_length);
    if (at != r) {
        for (i = r; i < OBSERVER_SEGMENTS; i++) *value_of(connection, i) = EMPTY;
    }
    for (i = 0; i < n; i++) *value_of(connection, at + i) = EMPTY;
    connection->read_pos = (at + n) % OBSERVER_SEGMENTS;
    __atomic_store_n(field(connection, 78), (uint16_t)connection->read_pos, __ATOMIC_RELEASE);
    return 1;
}

static void
end_connection(Connection *connection, const char *side)
{
    fprintf(stderr, "connection %u ended by %s\n", connection->number, side);
    if (connection->base != NULL) munmap(connection->base, FILE_BYTES);
    close(connection->fd);
    memset(connection, 0, sizeof(*connection));
    connection->fd = -1;
}

/// Reads everything that is there. Returns 0 if this side ended the connection.
static int
read_all(Connection *connection)
{
    while (connection->base != NULL && !connection->left_alone && read_message(connection)) {
        print_message(connection);
        connection->messages++;
        if (mode == MODE_SLOW) usleep(100 * 1000);
        if (mode == MODE_BAD_POSITION && connection->messages == 10) {
            __atomic_store_n(field(connection, 78), 65535, __ATOMIC_RELEASE);
            connection->left_alone = 1;
        }
        if (mode == MODE_CLOSE && connection->messages == 50) {
            end_connection(connection, "the peer");
            return 0;
        }
    }
    return 1;
}

static void
make_hole(int memory)
{
    if (fallocate(memory, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, HOLE_OFFSET, 100 * PAGE) != 0) {
        fail("fallocate: %s", strerror(errno));
    }
}

static int
make_huge_memory(void)
{
    int memory = memfd_create("observer", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB);
    struct statfs file_system;
    off_t page;

    if (memory < 0 || fstatfs(memory, &file_system) != 0) fail("a memfd with huge pages: %s", strerror(errno));
    page = (off_t)file_system.f_bsize;
    if (ftruncate(memory, ((off_t)FILE_BYTES + page - 1) / page * page) != 0) fail("ftruncate: %s", strerror(errno));
    return memory;
}

/// Makes the shared memory of this mode, and maps it if this side reads it.
static int
make_memory(Connection *connection)
{
    int memory = mode == MODE_HUGE_PAGES ? make_huge_memory() : memfd_create("observer", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    uint32_t size = OBSERVER_BYTES;
    uint32_t i;

    if (memory < 0) fail("memfd_create: %s", strerror(errno));
    if (mode == MODE_SMALL) {
        if (posix_fallocate(memory, 0, FILE_BYTES - PAGE) != 0) fail("the memory cannot be made");
    } else if (mode != MODE_HUGE_PAGES) {
        if (posix_fallocate(memory, 0, FILE_BYTES) != 0) fail("the memory cannot be made");
        connection->base = mmap(NULL, FILE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, memory, 0);
        if (connection->base == MAP_FAILED) fail("mmap: %s", strerror(errno));
        memcpy(connection->base, "observer", 8);
        memset(connection->base + 64, 0xFF, 8);
        memcpy(connection->base + 72, &size, 4);
        *field(connection, 80) = OBSERVER_SEGMENTS;
        for (i = 0; i < OBSERVER_SEGMENTS; i++) *value_of(connection, i) = EMPTY;
    }
    if (mode == MODE_HOLE) make_hole(memory);
    if (mode != MODE_UNSEALED && fcntl(memory, F_ADD_SEALS, ALL_SEALS) != 0) fail("the seals: %s", strerror(errno));
    return memory;
}

static void
answer(Connection *connection)
{
    static const unsigned char ready[16] = {
        'O', 'A', 'S', 'R', 1, 0, 0, 0, 0x00, 0x02, 0x00, 0x10, 0x52, 0x10, 0x20, 0x00
    };
    int memory = make_memory(connection);
    int descriptors[2] = { memory, memory };
    int count = mode == MODE_NO_DESCRIPTOR ? 0 : mode == MODE_TWO_DESCRIPTORS ? 2 : 1;
    struct iovec part = { (void *)(uintptr_t)ready, mode == MODE_SHORT_ANSWER ? 8 : 16 };
    union { struct cmsghdr header; char bytes[CMSG_SPACE(2 * sizeof(int))]; } control;
    struct msghdr data;
    struct cmsghdr *header;

    memset(&data, 0, sizeof(data));
    memset(&control, 0, sizeof(control));
    data.msg_iov = &part;
    data.msg_iovlen = 1;
    if (count > 0) {
        data.msg_control = &control;
        data.msg_controllen = CMSG_SPACE(count * sizeof(int));
        header = CMSG_FIRSTHDR(&data);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(count * sizeof(int));
        memcpy(CMSG_DATA(header), descriptors, count * sizeof(int));
    }
    if (sendmsg(connection->fd, &data, MSG_NOSIGNAL) != (ssize_t)part.iov_len) {
        fprintf(stderr, "connection %u: the answer was not sent\n", connection->number);
    }
    if (mode == MODE_HOLE_LATER) make_hole(memory);
    if (mode == MODE_STOP) connection->left_alone = 1;
    close(memory);
}

/// Takes the greeting, or what comes to wake this side. Returns 0 if the connection has ended.
static int
receive(Connection *connection)
{
    unsigned char bytes[4096];
    unsigned char expected[24];
    unsigned int worker;
    unsigned int workers;
    uint32_t ids[3];
    ssize_t n;

    if (connection->greeted == sizeof(connection->greeting)) {
        n = recv(connection->fd, bytes, sizeof(bytes), MSG_DONTWAIT);
    } else {
        n = recv(
            connection->fd,
            connection->greeting + connection->greeted,
            sizeof(connection->greeting) - connection->greeted,
            MSG_DONTWAIT
        );
    }
    if (n < 0 && errno == EAGAIN) return 1;
    if (n <= 0) return 0;
    if (connection->greeted == sizeof(connection->greeting)) return 1;

    connection->greeted += (unsigned int)n;
    if (connection->greeted < sizeof(connection->greeting)) return 1;
    worker = connection->greeting[6] | (unsigned int)connection->greeting[7] << 8;
    workers = connection->greeting[8] | (unsigned int)connection->greeting[9] << 8;
    memcpy(ids, connection->greeting + 12, sizeof(ids));
    observer_hello(expected, (uint16_t)worker, (uint16_t)workers, ids[0], ids[1], ids[2]);
    if (memcmp(expected, connection->greeting, sizeof(expected)) != 0) fail("the greeting is not valid");
    fprintf(
        stderr, "connection %u began worker=%u workers=%u pid=%u uid=%u gid=%u\n",
        connection->number, worker, workers, ids[0], ids[1], ids[2]
    );
    answer(connection);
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
}

int
main(int argc, char **argv)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    struct pollfd polled[MAX_CONNECTIONS + 1];
    int listener;
    int i;

    if (argc != 3 || strlen(argv[2]) >= sizeof(address.sun_path)) {
        fprintf(stderr, "usage: peer MODE SOCKET\n");
        return 2;
    }
    while (mode < MODES && strcmp(argv[1], mode_names[mode]) != 0) mode++;
    if (mode == MODES) {
        fprintf(stderr, "the mode %s is not known\n", argv[1]);
        return 2;
    }
    memcpy(address.sun_path, argv[2], strlen(argv[2]) + 1);
    unlink(argv[2]);
    listener = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        chmod(argv[2], 0666) != 0 || listen(listener, 64) != 0) {
        fail("the socket: %s", strerror(errno));
    }
    for (i = 0; i < MAX_CONNECTIONS; i++) connections[i].fd = -1;
    fprintf(stderr, "ready\n");

    while (1) {
        polled[MAX_CONNECTIONS] = (struct pollfd) { listener, POLLIN, 0 };
        for (i = 0; i < MAX_CONNECTIONS; i++) polled[i] = (struct pollfd) { connections[i].fd, POLLIN, 0 };
        // The counters come without waking this side, so it looks into the rings also after a time
        if (poll(polled, MAX_CONNECTIONS + 1, 50) < 0) fail("poll: %s", strerror(errno));
        for (i = 0; i < MAX_CONNECTIONS; i++) {
            int stands;

            if (connections[i].fd < 0) continue;
            stands = polled[i].revents == 0 || receive(&connections[i]);
            // What is in the ring can still be read after the end of the connection
            if (read_all(&connections[i]) && !stands) end_connection(&connections[i], "the module");
        }
        if (polled[MAX_CONNECTIONS].revents != 0) take_connection(listener);
    }
}
