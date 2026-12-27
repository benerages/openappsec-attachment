// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file behind.c
/// @brief The server behind nginx for the tests.
///
/// behind PORT
/// Writes to stdout for each request: milliseconds, "begin", method and path; and at its end: milliseconds, "end", path,
/// bytes=, complete=0 or 1, crc=. The CRC-32 is the one of zlib.crc32 of Python. A body has a Content-Length, or it is
/// chunked. All requests get "ok" and their path, but these beginnings of the path have a meaning:
///   /upgrade   the status 101, and then every byte back
///   /early/N   503 with Retry-After after N bytes of the body, and the rest is not read; /early/N/MS waits before it
///   /both      the head of the answer and the line "first" come at once, and the rest after the whole body
///   /events    an event stream: 5 events with a pause of 200 ms, each with a line "event" here
///   /slowly    reads 64 KiB, and then waits for 4 ms
///   /steps     writes milliseconds, "part", path and bytes= after each part that has arrived
///   /measure   leaves out the CRC-32
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HEAD_BYTES (256 * 1024)

static long long
now(void)
{
    struct timespec time;

    clock_gettime(CLOCK_MONOTONIC, &time);
    return (long long)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

static uint32_t crc_table[256];

static void
make_crc_table(void)
{
    uint32_t i;
    int bit;

    for (i = 0; i < 256; i++) {
        crc_table[i] = i;
        for (bit = 0; bit < 8; bit++) crc_table[i] = (crc_table[i] >> 1) ^ (0xEDB88320u & (0u - (crc_table[i] & 1u)));
    }
}

static uint32_t
add_crc(uint32_t crc, const char *bytes, size_t length)
{
    for (; length > 0; bytes++, length--) crc = crc_table[(crc ^ (unsigned char)*bytes) & 0xFF] ^ (crc >> 8);
    return crc;
}

/// A request while its body arrives.
typedef struct {
    int fd;
    const char *path;
    unsigned long long bytes; ///< Of the body, without the lines of its chunks.
    unsigned long long expected; ///< Without chunks.
    int is_chunked;
    int is_complete;
    uint32_t crc;
    unsigned long long in_chunk; ///< Bytes that are missing in this chunk.
    char line[64]; ///< The line of a chunk, as far as it is there.
    size_t line_length;
} Body;

static void
add_data(Body *body, const char *bytes, size_t length)
{
    if (strncmp(body->path, "/measure", 8) != 0) body->crc = add_crc(body->crc, bytes, length);
    body->bytes += length;
}

static int
has_prefix(const Body *body, const char *prefix)
{
    return strncmp(body->path, prefix, strlen(prefix)) == 0;
}

/// Takes what has arrived, and sees if the body is complete.
static void
take(Body *body, const char *bytes, size_t length)
{
    size_t n;

    if (!body->is_chunked) {
        add_data(body, bytes, length);
        body->is_complete = body->bytes == body->expected;
        return;
    }
    while (length > 0) {
        if (body->in_chunk > 0) {
            n = length < body->in_chunk ? length : (size_t)body->in_chunk;
            add_data(body, bytes, n);
            body->in_chunk -= n;
            bytes += n;
            length -= n;
            continue;
        }
        // A line is the end of a chunk without anything, the length of the next one, or the end of all after a 0
        if (body->line_length + 1 < sizeof(body->line)) body->line[body->line_length++] = *bytes;
        length--;
        if (*bytes++ != '\n') continue;
        body->line[body->line_length] = '\0';
        if (body->line_length > 2) {
            body->in_chunk = strtoull(body->line, NULL, 16);
            if (body->in_chunk == 0) body->is_complete = 1;
        }
        body->line_length = 0;
    }
}

static void
send_events(int fd)
{
    char event[64];
    int length;
    int i;

    for (i = 0; i < 5; i++) {
        length = snprintf(event, sizeof(event), "data: %d\n\n", i);
        if (send(fd, event, (size_t)length, MSG_NOSIGNAL) != length) return;
        printf("%lld event %d\n", now(), i);
        usleep(200 * 1000);
    }
}

static void
echo(int fd)
{
    static const char answer[] = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n";
    char bytes[4096];
    ssize_t n;

    send(fd, answer, sizeof(answer) - 1, MSG_NOSIGNAL);
    while ((n = recv(fd, bytes, sizeof(bytes), 0)) > 0) send(fd, bytes, (size_t)n, MSG_NOSIGNAL);
}

static void *
serve(void *argument)
{
    int fd = (int)(intptr_t)argument;
    char *head = calloc(1, HEAD_BYTES + 1);
    char *end = NULL;
    char *path;
    char *rest;
    char *header;
    char answer[256];
    size_t length = 0;
    unsigned long long early = 0;
    unsigned long early_pause = 0;
    Body body = { .fd = fd, .crc = 0xFFFFFFFFu };
    char *data;
    ssize_t n;

    if (head == NULL) exit(1);
    while (end == NULL && length < HEAD_BYTES && (n = recv(fd, head + length, HEAD_BYTES - length, 0)) > 0) {
        length += (size_t)n;
        end = memmem(head, length, "\r\n\r\n", 4);
    }
    if (end == NULL) goto done;
    end[2] = '\0';
    header = strcasestr(head, "\r\ncontent-length:");
    if (header != NULL) body.expected = strtoull(header + 17, NULL, 10);
    body.is_chunked = strcasestr(head, "\r\ntransfer-encoding: chunked") != NULL;
    path = strchr(head, ' ');
    if (path == NULL) goto done;
    *path++ = '\0';
    path[strcspn(path, " ")] = '\0';
    body.path = path;
    printf("%lld begin %s %s\n", now(), head, path);

    if (has_prefix(&body, "/upgrade")) {
        echo(fd);
        body.is_complete = 1;
        goto end;
    }
    if (has_prefix(&body, "/both")) {
        static const char first[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nfirst\n";

        send(fd, first, sizeof(first) - 1, MSG_NOSIGNAL);
    }
    if (has_prefix(&body, "/early/")) {
        early = strtoull(path + 7, &rest, 10);
        if (*rest == '/') early_pause = strtoul(rest + 1, NULL, 10);
    }
    data = malloc(65536);
    if (data == NULL) exit(1);
    take(&body, end + 4, length - (size_t)(end + 4 - head));
    // A part of the body can come with the head
    if (body.bytes > 0 && has_prefix(&body, "/steps")) printf("%lld part %s bytes=%llu\n", now(), path, body.bytes);
    while (!body.is_complete && (early == 0 || body.bytes < early) && (n = recv(fd, data, 65536, 0)) > 0) {
        take(&body, data, (size_t)n);
        if (has_prefix(&body, "/steps")) printf("%lld part %s bytes=%llu\n", now(), path, body.bytes);
        if (has_prefix(&body, "/slowly")) usleep(4000);
    }
    free(data);
    if (early > 0) {
        usleep((useconds_t)early_pause * 1000);
        n = snprintf(answer, sizeof(answer), "HTTP/1.1 503 Busy\r\nRetry-After: 7\r\nConnection: close\r\n"
            "Content-Length: 5\r\n\r\nbusy\n");
        send(fd, answer, (size_t)n, MSG_NOSIGNAL);
        // The answer gets lost if the rest of the body meets a closed socket
        shutdown(fd, SHUT_WR);
        while (recv(fd, head, HEAD_BYTES, 0) > 0) continue;
        goto done;
    }
    if (body.is_complete && has_prefix(&body, "/both")) send(fd, "second\n", 7, MSG_NOSIGNAL);
    if (body.is_complete && has_prefix(&body, "/events")) {
        static const char events[] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\n";

        send(fd, events, sizeof(events) - 1, MSG_NOSIGNAL);
        send_events(fd);
    } else if (body.is_complete && !has_prefix(&body, "/both")) {
        n = snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %zu\r\n\r\nok %.100s\n",
            strnlen(path, 100) + 4, path);
        send(fd, answer, (size_t)n, MSG_NOSIGNAL);
    }
end:
    printf("%lld end %s bytes=%llu complete=%d crc=%u\n", now(), path, body.bytes, body.is_complete, ~body.crc);
done:
    close(fd);
    free(head);
    return NULL;
}

int
main(int argc, char **argv)
{
    struct sockaddr_in address = { .sin_family = AF_INET };
    pthread_attr_t attributes;
    pthread_t thread;
    int one = 1;
    int listener = socket(AF_INET, SOCK_STREAM, 0);

    if (argc != 2) return 2;
    make_crc_table();
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    address.sin_port = htons((uint16_t)atoi(argv[1]));
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 1024) != 0) {
        perror("behind");
        return 1;
    }
    pthread_attr_init(&attributes);
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    fprintf(stderr, "ready\n");
    while (1) {
        int fd = accept(listener, NULL, NULL);

        if (fd >= 0 && pthread_create(&thread, &attributes, serve, (void *)(intptr_t)fd) != 0) close(fd);
    }
}
