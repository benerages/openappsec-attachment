// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file behind.c
/// @brief The server behind nginx for the tests.
///
/// behind PORT
/// Writes to stdout for each request: milliseconds, "begin", method and path; and at its end: milliseconds, "end", path,
/// bytes=, complete=0 or 1, crc=. The CRC-32 is the one of zlib.crc32 of Python. A path that begins with /upgrade gets
/// the status 101, and then every byte back. All others get "ok" and their path. A request has a Content-Length, or no
/// body.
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

static uint32_t
add_crc(uint32_t crc, const char *bytes, size_t length)
{
    unsigned int bit;

    for (; length > 0; bytes++, length--) {
        crc ^= (unsigned char)*bytes;
        for (bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return crc;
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
    char *header;
    char answer[256];
    size_t length = 0;
    size_t rest;
    unsigned long long bytes = 0;
    unsigned long long expected = 0;
    uint32_t crc = 0xFFFFFFFFu;
    ssize_t n;

    if (head == NULL) exit(1);
    while (end == NULL && length < HEAD_BYTES && (n = recv(fd, head + length, HEAD_BYTES - length, 0)) > 0) {
        length += (size_t)n;
        end = memmem(head, length, "\r\n\r\n", 4);
    }
    if (end == NULL) goto done;
    rest = length - (size_t)(end + 4 - head);
    end[2] = '\0';
    header = strcasestr(head, "\r\ncontent-length:");
    if (header != NULL) expected = strtoull(header + 17, NULL, 10);
    path = strchr(head, ' ');
    if (path == NULL) goto done;
    *path++ = '\0';
    path[strcspn(path, " ")] = '\0';
    printf("%lld begin %s %s\n", now(), head, path);

    if (strncmp(path, "/upgrade", 8) == 0) {
        echo(fd);
    } else {
        char *data = malloc(65536);

        if (data == NULL) exit(1);
        crc = add_crc(crc, end + 4, rest);
        bytes = rest;
        while (bytes < expected && (n = recv(fd, data, 65536, 0)) > 0) {
            crc = add_crc(crc, data, (size_t)n);
            bytes += (unsigned long long)n;
        }
        free(data);
        n = snprintf(answer, sizeof(answer), "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %zu\r\n\r\nok %.100s\n",
            strnlen(path, 100) + 4, path);
        if (bytes == expected) send(fd, answer, (size_t)n, MSG_NOSIGNAL);
    }
    printf("%lld end %s bytes=%llu complete=%d crc=%u\n", now(), path, bytes, bytes == expected, ~crc);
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
