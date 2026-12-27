// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file failing_state_test.c
/// @brief Tests of ngx_cp_failing_state.c without nginx: this file has the types and functions that it needs.
#define _DEFAULT_SOURCE

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

// The headers of the module need nginx, so they are left out
#define __NGX_CP_FAILING_STATE_H__
#define __NGX_CP_UTILS_H__
#define __NGX_CP_INITIALIZER_H__
#define __NGX_CP_METRIC_H__

#define NGX_OK 0

typedef intptr_t ngx_int_t;
typedef uintptr_t ngx_uint_t;
typedef intptr_t ngx_flag_t;

typedef enum { TRAFFIC_VERDICT_INSPECT, TRAFFIC_VERDICT_ACCEPT, TRAFFIC_VERDICT_DROP } ServiceVerdict;

typedef struct {
    ServiceVerdict verdict;
    struct timespec session_start_time;
    double req_proccesing_time;
    double res_proccesing_time;
} ngx_http_cp_session_data;

static uint64_t now_sec = 1000;

static struct timeval
get_timeout_val_sec(uint64_t seconds)
{
    struct timeval value = { (time_t)(now_sec + seconds), 0 };

    return value;
}

static int
is_timeout_reached(struct timeval *timeout)
{
    return (uint64_t)timeout->tv_sec <= now_sec;
}

/// Reads all arguments, as the function that writes them does.
#define write_dbg(level, ...) do { char line[512]; snprintf(line, sizeof(line), __VA_ARGS__); } while (0)
#define updateMetricField(field, value) ((void)(value))

#include "../../ngx_cp_failing_state.c"

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            printf("FAILED line %d: %s\n", __LINE__, #condition); \
            return 1; \
        } \
    } while (0)

/// Failures until the pause begins. Returns its length.
static ngx_uint_t
pause_after_failures(void)
{
    int i;

    for (i = 0; i < 100 && !current_periodic_failure.is_transparent_mode_active; i++) {
        ngx_http_cp_session_data session = { .verdict = TRAFFIC_VERDICT_INSPECT };

        handle_inspection_failure(1, NGX_OK, &session);
    }
    return current_periodic_failure.transparent_interval_boundry;
}

int
main(void)
{
    static const ngx_uint_t expected[] = { 60, 300, 600, 600, 600 };
    size_t i;

    reset_transparent_mode();
    for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        CHECK(!is_in_transparent_mode());
        CHECK(pause_after_failures() == expected[i]);
        CHECK(is_in_transparent_mode());
        now_sec += expected[i];
    }
    printf("passed the pauses get longer up to the last one\n");
    return 0;
}
