/* Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef LOG_SINK_H
#define LOG_SINK_H

#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#define W_LOG_SINK_BUFFER_SIZE (64u * 1024u)

typedef struct w_log_sink {
    char path[PATH_MAX];
    pthread_mutex_t lock;
    FILE *handle;
    uint64_t generation;
    size_t buffer_capacity;
    size_t buffered;
    int open_errno;
    unsigned char buffer[W_LOG_SINK_BUFFER_SIZE];
} w_log_sink_t;

enum w_log_sink_rotation_result {
    W_LOG_SINK_ROTATED = 0,
    W_LOG_SINK_ABSENT = 1,
    W_LOG_SINK_FAILED = -1
};

int w_log_sink_init(w_log_sink_t *sink, const char *path);
void w_log_sink_destroy(w_log_sink_t *sink);

void w_log_sink_lock(w_log_sink_t *sink);
void w_log_sink_unlock(w_log_sink_t *sink);

int w_log_sink_write_locked(w_log_sink_t *sink, const void *data, size_t length);
int w_log_sink_write(w_log_sink_t *sink, const void *data, size_t length);
int w_log_sink_printf_locked(w_log_sink_t *sink, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

int w_log_sink_flush_locked(w_log_sink_t *sink);
int w_log_sink_flush(w_log_sink_t *sink);

uint64_t w_log_sink_generation(w_log_sink_t *sink);
int w_log_sink_rotate(w_log_sink_t *sink, const char *archive_path);

#endif /* LOG_SINK_H */
