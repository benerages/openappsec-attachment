// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file late.c
/// @brief Lets the registration thread end only some time after it is cancelled, and logs when it goes on and when nginx
/// unloads its modules. Only for tests.
///
/// nginx loads it with LD_PRELOAD. It uses no library, because the one of nginx can be another one than the one of the
/// compiler.
#define _GNU_SOURCE
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#define NEXT_LIBRARY ((void *)-1)
#define VISIBLE __attribute__((visibility("default")))
#define LOG(text) ((void)!write(STDERR_FILENO, text "\n", sizeof(text)))

extern void *dlsym(void *handle, const char *name);

static int is_cancelled;

VISIBLE int
pthread_cancel(pthread_t thread)
{
    int (*next)(pthread_t);

    *(void **)&next = dlsym(NEXT_LIBRARY, "pthread_cancel");
    __atomic_store_n(&is_cancelled, 1, __ATOMIC_SEQ_CST);
    return next(thread);
}

/// Only the registration thread calls it
VISIBLE unsigned
sleep(unsigned seconds)
{
    const struct timespec millisecond = {.tv_nsec = 1000000};
    int state;

    (void)seconds;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state);
    while (!__atomic_load_n(&is_cancelled, __ATOMIC_SEQ_CST)) nanosleep(&millisecond, 0);
    for (int i = 0; i < 200; i++) nanosleep(&millisecond, 0);
    LOG("late: the thread goes on");
    pthread_setcancelstate(state, 0);
    return 0;
}

VISIBLE int
dlclose(void *handle)
{
    int (*next)(void *);

    *(void **)&next = dlsym(NEXT_LIBRARY, "dlclose");
    if (__atomic_load_n(&is_cancelled, __ATOMIC_SEQ_CST)) LOG("late: a module is unloaded");
    return next(handle);
}
