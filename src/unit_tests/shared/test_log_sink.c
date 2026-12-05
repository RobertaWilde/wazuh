/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "log_sink.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

#define STRESS_LINE_COUNT 100000u
#define STRESS_WRITER_COUNT 4u
#define STRESS_LINES_PER_WRITER (STRESS_LINE_COUNT / STRESS_WRITER_COUNT)

static char g_test_dir[256];
static _Atomic unsigned long g_stress_next_id;

static int test_setup(void ** state) {
    const char * tmpdir = getenv("TMPDIR");

    (void)state;
    snprintf(g_test_dir, sizeof(g_test_dir), "%s/wazuh-log-sink-XXXXXX",
             (tmpdir != NULL && tmpdir[0] != '\0') ? tmpdir : "/tmp");
    return mkdtemp(g_test_dir) == NULL;
}

static void remove_tree(const char * directory) {
    DIR * dir = opendir(directory);
    struct dirent * entry;
    char path[PATH_MAX];

    if (dir == NULL) {
        return;
    }

    while ((entry = readdir(dir)) != NULL) {
        struct stat statbuf;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);
        if (lstat(path, &statbuf) == 0) {
            if (S_ISDIR(statbuf.st_mode)) {
                remove_tree(path);
                rmdir(path);
            } else {
                unlink(path);
            }
        }
    }

    closedir(dir);
    rmdir(directory);
}

static int test_teardown(void ** state) {
    (void)state;
    remove_tree(g_test_dir);
    return 0;
}

static void test_path(char * buffer, size_t size, const char * name) {
    snprintf(buffer, size, "%s/%s", g_test_dir, name);
}

static char * read_whole_file(const char * path, size_t * length_out) {
    struct stat statbuf;
    FILE * file;
    char * content;
    size_t length;

    if (stat(path, &statbuf) != 0 || !S_ISREG(statbuf.st_mode)) {
        return NULL;
    }

    length = (size_t)statbuf.st_size;
    content = malloc(length + 1);
    assert_non_null(content);

    file = fopen(path, "rb");
    assert_non_null(file);
    assert_int_equal(fread(content, 1, length, file), length);
    assert_int_equal(fclose(file), 0);
    content[length] = '\0';
    *length_out = length;
    return content;
}

static void assert_file_content(const char * path, const char * expected) {
    size_t length;
    char * content = read_whole_file(path, &length);

    assert_non_null(content);
    assert_int_equal(length, strlen(expected));
    assert_memory_equal(content, expected, length);
    free(content);
}

static unsigned count_line_ids(const char * directory, unsigned char * seen, size_t capacity,
                              unsigned * duplicates) {
    DIR * dir = opendir(directory);
    struct dirent * entry;
    unsigned total = 0;

    assert_non_null(dir);

    while ((entry = readdir(dir)) != NULL) {
        char path[PATH_MAX];
        size_t length;
        char * content;
        const char * cursor;

        if (entry->d_name[0] == '.') {
            continue;
        }

        snprintf(path, sizeof(path), "%s/%s", directory, entry->d_name);
        content = read_whole_file(path, &length);
        if (content == NULL) {
            continue;
        }

        for (cursor = content; (cursor = strstr(cursor, "LINE-")) != NULL; cursor += 5) {
            unsigned long id;

            if (sscanf(cursor, "LINE-%6lu", &id) != 1 || id >= capacity) {
                free(content);
                closedir(dir);
                fail_msg("Malformed or out-of-range stress line: %.32s", cursor);
            }

            if (seen[id]) {
                (*duplicates)++;
            } else {
                seen[id] = 1;
            }
            total++;
        }

        free(content);
    }

    closedir(dir);
    return total;
}

static void test_sink_buffered_write_and_flush(void ** state) {
    w_log_sink_t sink;
    char path[PATH_MAX];

    (void)state;
    test_path(path, sizeof(path), "active.log");

    assert_int_equal(w_log_sink_init(&sink, path), 0);
    assert_int_equal(w_log_sink_generation(&sink), 0);
    assert_int_equal(w_log_sink_write(&sink, "hello\n", 6), 0);
    assert_int_equal(w_log_sink_generation(&sink), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);

    assert_file_content(path, "hello\n");
    w_log_sink_destroy(&sink);
}

static void test_rotation_failure_keeps_state_and_data(void ** state) {
    w_log_sink_t sink;
    char active[PATH_MAX];
    char bad_archive[PATH_MAX];
    char good_archive[PATH_MAX];

    (void)state;
    test_path(active, sizeof(active), "failure-active.log");
    snprintf(bad_archive, sizeof(bad_archive), "%s/missing-directory/archive.log", g_test_dir);
    test_path(good_archive, sizeof(good_archive), "failure-archive.log");

    assert_int_equal(w_log_sink_init(&sink, active), 0);
    assert_int_equal(w_log_sink_write(&sink, "before-failure\n", strlen("before-failure\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);

    expect_any(__wrap__mferror, formatted_msg);
    assert_int_equal(w_log_sink_rotate(&sink, bad_archive), W_LOG_SINK_FAILED);
    assert_int_equal(w_log_sink_generation(&sink), 0);
    assert_file_content(active, "before-failure\n");

    assert_int_equal(w_log_sink_write(&sink, "after-failure\n", strlen("after-failure\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);
    assert_file_content(active, "before-failure\nafter-failure\n");

    assert_int_equal(w_log_sink_rotate(&sink, good_archive), W_LOG_SINK_ROTATED);
    assert_int_equal(w_log_sink_generation(&sink), 1);
    assert_file_content(good_archive, "before-failure\nafter-failure\n");

    assert_int_equal(w_log_sink_write(&sink, "new-generation\n", strlen("new-generation\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);
    assert_file_content(active, "new-generation\n");

    w_log_sink_destroy(&sink);
}

static void test_consecutive_rotations_partition_generations(void ** state) {
    w_log_sink_t sink;
    char active[PATH_MAX];
    char first_archive[PATH_MAX];
    char second_archive[PATH_MAX];

    (void)state;
    test_path(active, sizeof(active), "consecutive-active.log");
    test_path(first_archive, sizeof(first_archive), "consecutive-001.log");
    test_path(second_archive, sizeof(second_archive), "consecutive-002.log");

    assert_int_equal(w_log_sink_init(&sink, active), 0);

    assert_int_equal(w_log_sink_write(&sink, "generation-zero\n", strlen("generation-zero\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);
    assert_int_equal(w_log_sink_rotate(&sink, first_archive), W_LOG_SINK_ROTATED);
    assert_int_equal(w_log_sink_generation(&sink), 1);

    assert_int_equal(w_log_sink_write(&sink, "generation-one\n", strlen("generation-one\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);
    assert_int_equal(w_log_sink_rotate(&sink, second_archive), W_LOG_SINK_ROTATED);
    assert_int_equal(w_log_sink_generation(&sink), 2);

    assert_int_equal(w_log_sink_write(&sink, "generation-two\n", strlen("generation-two\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);

    assert_file_content(first_archive, "generation-zero\n");
    assert_file_content(second_archive, "generation-one\n");
    assert_file_content(active, "generation-two\n");

    w_log_sink_destroy(&sink);
}

static void test_deleted_file_recovers_and_keeps_buffer(void ** state) {
    w_log_sink_t sink;
    char active[PATH_MAX];
    char archive[PATH_MAX];
    char next_archive[PATH_MAX];

    (void)state;
    test_path(active, sizeof(active), "deleted-active.log");
    test_path(archive, sizeof(archive), "deleted-absent-archive.log");
    test_path(next_archive, sizeof(next_archive), "deleted-rotated-archive.log");

    assert_int_equal(w_log_sink_init(&sink, active), 0);
    assert_int_equal(w_log_sink_write(&sink, "already-flushed\n", strlen("already-flushed\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);

    assert_int_equal(unlink(active), 0);
    assert_int_equal(w_log_sink_write(&sink, "pending-after-delete\n", strlen("pending-after-delete\n")), 0);

    assert_int_equal(w_log_sink_rotate(&sink, archive), W_LOG_SINK_ABSENT);
    assert_true(w_log_sink_generation(&sink) >= 1);
    assert_file_content(active, "pending-after-delete\n");

    assert_int_equal(w_log_sink_rotate(&sink, next_archive), W_LOG_SINK_ROTATED);
    assert_file_content(next_archive, "pending-after-delete\n");

    assert_int_equal(w_log_sink_write(&sink, "after-delete-recovery\n", strlen("after-delete-recovery\n")), 0);
    assert_int_equal(w_log_sink_flush(&sink), 0);
    assert_file_content(active, "after-delete-recovery\n");

    w_log_sink_destroy(&sink);
}

typedef struct {
    w_log_sink_t * sink;
    _Atomic unsigned long completed;
    _Atomic int failed;
    unsigned long lines_per_writer;
} stress_writer_context;

static void * stress_writer_main(void * argument) {
    stress_writer_context * context = (stress_writer_context *)argument;
    unsigned long writer_index;

    for (writer_index = 0; writer_index < context->lines_per_writer; writer_index++) {
        char marker[32];
        unsigned long id = atomic_fetch_add_explicit(&g_stress_next_id, 1, memory_order_relaxed);
        int marker_length = snprintf(marker, sizeof(marker), "LINE-%06lu", id);
        int result = 0;

        if (marker_length <= 0 || (size_t)marker_length >= sizeof(marker)) {
            atomic_store_explicit(&context->failed, 1, memory_order_relaxed);
        }

        w_log_sink_lock(context->sink);
        if (result == 0) {
            result = w_log_sink_printf_locked(context->sink,
                                             "2026-12-06 05:00:00 test-tag: INFO: ");
        }
        if (result == 0) {
            result = w_log_sink_write_locked(context->sink, marker, (size_t)marker_length);
        }
        if (result == 0) {
            result = w_log_sink_write_locked(context->sink, "\n", 1);
        }
        if (result == 0) {
            result = w_log_sink_flush_locked(context->sink);
        }
        w_log_sink_unlock(context->sink);

        if (result != 0) {
            atomic_store_explicit(&context->failed, 1, memory_order_relaxed);
        }

        atomic_fetch_add_explicit(&context->completed, 1, memory_order_relaxed);
    }

    return NULL;
}

static void test_100000_lines_concurrent_rotation_has_no_loss(void ** state) {
    w_log_sink_t sink;
    char active[PATH_MAX];
    pthread_t writers[STRESS_WRITER_COUNT];
    stress_writer_context contexts[STRESS_WRITER_COUNT];
    unsigned char * seen;
    unsigned duplicates = 0;
    unsigned total;
    struct timespec start_time;
    struct timespec end_time;
    double elapsed;
    const unsigned long thresholds[] = {10000, 25000, 40000, 55000, 70000, 85000, 95000};
    size_t threshold_index;

    (void)state;
    test_path(active, sizeof(active), "stress-active.log");
    assert_int_equal(w_log_sink_init(&sink, active), 0);

    seen = calloc(STRESS_LINE_COUNT, 1);
    assert_non_null(seen);
    atomic_init(&g_stress_next_id, 0);

    clock_gettime(CLOCK_MONOTONIC, &start_time);

    memset(contexts, 0, sizeof(contexts));
    for (unsigned i = 0; i < STRESS_WRITER_COUNT; i++) {
        contexts[i].sink = &sink;
        contexts[i].lines_per_writer = STRESS_LINES_PER_WRITER;
        atomic_init(&contexts[i].completed, 0);
        atomic_init(&contexts[i].failed, 0);
        assert_int_equal(pthread_create(&writers[i], NULL, stress_writer_main, &contexts[i]), 0);
    }

    for (threshold_index = 0; threshold_index < sizeof(thresholds) / sizeof(thresholds[0]); threshold_index++) {
        char archive[PATH_MAX];
        int rotation_result;
        unsigned long completed;

        do {
            completed = 0;
            for (unsigned i = 0; i < STRESS_WRITER_COUNT; i++) {
                completed += atomic_load_explicit(&contexts[i].completed, memory_order_relaxed);
            }
            if (completed >= thresholds[threshold_index]) {
                break;
            }
            struct timespec delay = { .tv_sec = 0, .tv_nsec = 1000000 };
            nanosleep(&delay, NULL);
        } while (1);

        snprintf(archive, sizeof(archive), "%s/stress-rot-%02zu.log", g_test_dir, threshold_index);
        rotation_result = w_log_sink_rotate(&sink, archive);
        assert_int_equal(rotation_result, W_LOG_SINK_ROTATED);
    }

    for (unsigned i = 0; i < STRESS_WRITER_COUNT; i++) {
        assert_int_equal(pthread_join(writers[i], NULL), 0);
        assert_int_equal(atomic_load_explicit(&contexts[i].failed, memory_order_relaxed), 0);
    }

    assert_int_equal(w_log_sink_flush(&sink), 0);
    clock_gettime(CLOCK_MONOTONIC, &end_time);
    elapsed = (double)(end_time.tv_sec - start_time.tv_sec) +
              (double)(end_time.tv_nsec - start_time.tv_nsec) / 1000000000.0;

    total = count_line_ids(g_test_dir, seen, STRESS_LINE_COUNT, &duplicates);
    assert_int_equal(total, STRESS_LINE_COUNT);
    assert_int_equal(duplicates, 0);
    for (unsigned i = 0; i < STRESS_LINE_COUNT; i++) {
        assert_true(seen[i] != 0);
    }

    printf("100000-line concurrent rotation completed in %.3f seconds\n", elapsed);
    assert_true(elapsed < 30.0);

    free(seen);
    w_log_sink_destroy(&sink);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_sink_buffered_write_and_flush, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_rotation_failure_keeps_state_and_data, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_consecutive_rotations_partition_generations, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deleted_file_recovers_and_keeps_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_100000_lines_concurrent_rotation_has_no_loss, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
