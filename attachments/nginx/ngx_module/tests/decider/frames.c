// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file frames.c
/// @brief A server behind nginx that speaks HTTP/2 without TLS, for the tests.
///
/// frames PORT
/// It reads slowly into a small buffer, and gives its window in steps, so that nginx has frames that wait for the
/// connection and a buffer that is only partly in frames at the same time. A body is a row of words of 8 bytes, the
/// highest first: 2 bytes with the number of the request, and 6 with the position of the word in the body. The first word
/// says which request it is. At the end of each body it answers 200 and writes to stdout: "end", the number, bytes=,
/// wrong=, the words that are not as they have to be, and foreign=, those of them with the number of another request.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PREFACE_BYTES 24
#define HEAD_BYTES 9
#define BUFFER_BYTES 4096 ///< Of the socket.
#define READ_BYTES 4096
#define PAUSE_USEC 500

enum { DATA = 0, HEADERS = 1, SETTINGS = 4, PING = 6, WINDOW_UPDATE = 8 };
enum { END_STREAM = 1, ACK = 1, END_HEADERS = 4, PADDED = 8 };

/// The window grows by one of these after the other, each time so much was read.
static const uint32_t steps[] = { 9000, 24000, 3000, 31000, 14000 };
#define STEPS (sizeof(steps) / sizeof(*steps))

typedef struct {
    int fd;
    uint32_t stream;
    uint64_t word;
    uint64_t number;
    uint64_t bytes; ///< Of the body so far.
    uint64_t wrong, foreign;
    uint32_t not_given; ///< Bytes that were read since the window has grown.
    unsigned int step;
} Connection;

static void
send_frame(const Connection *c, unsigned char type, unsigned char flags, uint32_t stream, const void *payload, unsigned char length)
{
    unsigned char frame[HEAD_BYTES + 16] = { 0, 0, length, type, flags };

    stream = htonl(stream);
    memcpy(frame + 5, &stream, 4);
    if (length > 0) memcpy(frame + HEAD_BYTES, payload, length);
    send(c->fd, frame, HEAD_BYTES + (size_t)length, MSG_NOSIGNAL);
}

static void
take_byte(Connection *c, unsigned char byte)
{
    uint64_t at = c->bytes / 8;

    c->word = c->word << 8 | byte;
    if (++c->bytes % 8 != 0) return;
    if (at == 0) c->number = c->word >> 48;
    if (c->word == (c->number << 48 | at)) return;
    c->wrong++;
    c->foreign += c->word >> 48 != c->number;
}

static void
grow_window(Connection *c, uint32_t length)
{
    uint32_t more;

    for (c->not_given += length; c->not_given >= steps[c->step]; c->step = (c->step + 1) % STEPS) {
        c->not_given -= steps[c->step];
        more = htonl(steps[c->step]);
        send_frame(c, WINDOW_UPDATE, 0, 0, &more, 4);
        send_frame(c, WINDOW_UPDATE, 0, c->stream, &more, 4);
    }
}

static void
end_body(Connection *c)
{
    // The status 200 of the static table
    send_frame(c, HEADERS, END_STREAM | END_HEADERS, c->stream, "\x88", 1);
    printf("end %llu bytes=%llu wrong=%llu foreign=%llu\n", (unsigned long long)c->number, (unsigned long long)c->bytes,
        (unsigned long long)c->wrong, (unsigned long long)c->foreign);
    c->bytes = c->wrong = c->foreign = 0;
}

static void *
serve(void *argument)
{
    Connection c = { .fd = (int)(intptr_t)argument };
    unsigned char bytes[READ_BYTES];
    unsigned char head[PREFACE_BYTES];
    size_t wanted = PREFACE_BYTES; ///< The preface comes first, and then the heads of the frames.
    size_t got = 0;
    int in_frame = 0; ///< The head is complete.
    uint32_t left = 0; ///< Bytes of the payload that have not come yet.
    ssize_t n;
    ssize_t i;

    send_frame(&c, SETTINGS, 0, 0, NULL, 0);
    while ((n = recv(c.fd, bytes, sizeof(bytes), 0)) > 0) {
        for (i = 0; i < n; i++) {
            if (in_frame) {
                if (head[3] == DATA) take_byte(&c, bytes[i]);
                left--;
            } else {
                head[got++] = bytes[i];
                if (got < wanted) continue;
                got = 0;
                if (wanted == PREFACE_BYTES) {
                    wanted = HEAD_BYTES;
                    continue;
                }
                in_frame = 1;
                left = (uint32_t)head[0] << 16 | (uint32_t)head[1] << 8 | head[2];
                if (head[3] == HEADERS) {
                    memcpy(&c.stream, head + 5, 4);
                    c.stream = ntohl(c.stream);
                }
                if (head[3] == SETTINGS && !(head[4] & ACK)) send_frame(&c, SETTINGS, ACK, 0, NULL, 0);
                if (head[3] == DATA) grow_window(&c, left);
                if (head[3] == PING || (head[3] == DATA && (head[4] & PADDED))) {
                    fprintf(stderr, "a frame that nginx does not send\n");
                    exit(1);
                }
            }
            if (left > 0) continue;
            in_frame = 0;
            if (head[3] == DATA && (head[4] & END_STREAM)) end_body(&c);
        }
        usleep(PAUSE_USEC);
    }
    close(c.fd);
    return NULL;
}

int
main(int argc, char **argv)
{
    struct sockaddr_in address = { .sin_family = AF_INET };
    pthread_attr_t attributes;
    pthread_t thread;
    int one = 1;
    int size = BUFFER_BYTES;
    int listener = socket(AF_INET, SOCK_STREAM, 0);

    if (argc != 2) return 2;
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    address.sin_port = htons((uint16_t)atoi(argv[1]));
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    // The connections get it from here, before their first byte
    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 64) != 0) {
        perror("frames");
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
