// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file interrupt.c
/// @brief Ends every other call that must not wait as if a signal had interrupted it. Only for tests.
///
/// nginx loads it with LD_PRELOAD. Each function counts for itself, and its first call is interrupted. Of what is sent,
/// only the 4 bytes that wake oas-agent count, so that the greeting goes out.
/// It uses no library, because the one of nginx can be another one than the one of the compiler.
#define _GNU_SOURCE
#include <errno.h>
#include <sys/socket.h>

#define NEXT_LIBRARY ((void *)-1)
#define VISIBLE __attribute__((visibility("default")))

extern void *dlsym(void *handle, const char *name);

VISIBLE ssize_t
recv(int fd, void *buffer, size_t size, int flags)
{
    static ssize_t (*next)(int, void *, size_t, int);
    static unsigned calls;

    if (next == 0) *(void **)&next = dlsym(NEXT_LIBRARY, "recv");
    if ((flags & MSG_DONTWAIT) && calls++ % 2 == 0) {
        errno = EINTR;
        return -1;
    }
    return next(fd, buffer, size, flags);
}

VISIBLE ssize_t
recvmsg(int fd, struct msghdr *message, int flags)
{
    static ssize_t (*next)(int, struct msghdr *, int);
    static unsigned calls;

    if (next == 0) *(void **)&next = dlsym(NEXT_LIBRARY, "recvmsg");
    if ((flags & MSG_DONTWAIT) && calls++ % 2 == 0) {
        errno = EINTR;
        return -1;
    }
    return next(fd, message, flags);
}

VISIBLE ssize_t
send(int fd, const void *buffer, size_t size, int flags)
{
    static ssize_t (*next)(int, const void *, size_t, int);
    static unsigned calls;

    if (next == 0) *(void **)&next = dlsym(NEXT_LIBRARY, "send");
    if ((flags & MSG_DONTWAIT) && size == 4 && calls++ % 2 == 0) {
        errno = EINTR;
        return -1;
    }
    return next(fd, buffer, size, flags);
}
