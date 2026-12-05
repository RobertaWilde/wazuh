/* Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "log_sink.h"

FILE * w_log_sink_open_file(const char * path) {
#ifdef WIN32
    return wfopen(path, "a");
#else
    const int flags = O_WRONLY | O_APPEND | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    const char * name = strrchr(path, '/');
    char dir[PATH_MAX + 1] = ".";
    bool created = false;
    FILE * fp;
    int fd;

    if (name) {
        if ((size_t)(name - path) >= sizeof(dir)) {
            errno = ENAMETOOLONG;
            return NULL;
        }
        memcpy(dir, path, (size_t)(name - path));
        dir[name - path] = '\0';
        name++;
    } else {
        name = path;
    }

    fd = w_openat_nofollow_vetted(dir, name, flags, 0);
    if (fd < 0 && errno == ENOENT) {
        fd = w_openat_nofollow_vetted(dir, name, flags | O_CREAT | O_EXCL, 0660);
        if (fd >= 0) {
            created = true;
        } else if (errno == EEXIST) {
            fd = w_openat_nofollow_vetted(dir, name, flags, 0);
        }
    }

    if (fd < 0) {
        if (errno == EMLINK || errno == EINVAL || errno == ELOOP) {
            static int vet_warned = 0;
            if (!vet_warned) {
                vet_warned = 1;
                (void)fprintf(stderr, "wazuh: not writing log '%s': %s; it must be a lone regular file, "
                                      "not a symlink, FIFO or hard-linked file\n", path, strerror(errno));
            }
        }
        return NULL;
    }

    if (created) {
        if (fchmod(fd, 0660) != 0) {
            /* Keep the descriptor and report the write/open failure through the next write. */
        }

        if (getuid() == 0) {
            gid_t group;

            if ((group = Privsep_GetGroup(GROUPGLOBAL)) != (gid_t)-1) {
                if (fchown(fd, 0, group) != 0) {
                    /* The file remains usable; ownership is not part of the rotation protocol. */
                }
            }
        }
    }

    if ((fp = fdopen(fd, "a")) == NULL) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }

    return fp;
#endif
}

int w_log_sink_init(w_log_sink_t * sink, const char * path) {
    pthread_mutexattr_t lock_attributes;
    int mutex_error;

    if (sink == NULL || path == NULL || strlen(path) == 0 || strlen(path) >= sizeof(sink->path)) {
        errno = EINVAL;
        return -1;
    }

    memset(sink, 0, sizeof(*sink));

    if (pthread_mutexattr_init(&lock_attributes) != 0) {
        return -1;
    }

    /* rename_ex() reports a failure through the logger, which can re-enter the same sink. */
    if (pthread_mutexattr_settype(&lock_attributes, PTHREAD_MUTEX_RECURSIVE) != 0) {
        (void)pthread_mutexattr_destroy(&lock_attributes);
        return -1;
    }

    mutex_error = pthread_mutex_init(&sink->lock, &lock_attributes);
    (void)pthread_mutexattr_destroy(&lock_attributes);
    if (mutex_error != 0) {
        return -1;
    }

    snprintf(sink->path, sizeof(sink->path), "%s", path);
    sink->buffer_capacity = sizeof(sink->buffer);
    return 0;
}

void w_log_sink_destroy(w_log_sink_t * sink) {
    if (sink == NULL) {
        return;
    }

    w_log_sink_lock(sink);
    (void)w_log_sink_flush_locked(sink);

    if (sink->handle != NULL) {
        (void)fclose(sink->handle);
        sink->handle = NULL;
    }

    sink->buffered = 0;
    w_log_sink_unlock(sink);
    (void)pthread_mutex_destroy(&sink->lock);
}

void w_log_sink_lock(w_log_sink_t * sink) {
    (void)pthread_mutex_lock(&sink->lock);
}

void w_log_sink_unlock(w_log_sink_t * sink) {
    (void)pthread_mutex_unlock(&sink->lock);
}

static int path_matches_handle(const w_log_sink_t * sink) {
    int fd;

    if (sink->handle == NULL) {
        return 0;
    }

    fd = fileno(sink->handle);
    if (fd < 0) {
        return 0;
    }

#ifndef WIN32
    return w_path_names_fd(sink->path, fd);
#else
    struct stat path_stat;
    struct stat handle_stat;

    if (stat(sink->path, &path_stat) != 0 || fstat(fd, &handle_stat) != 0) {
        return 0;
    }

    return path_stat.st_dev == handle_stat.st_dev && path_stat.st_ino == handle_stat.st_ino;
#endif
}

static int open_handle_locked(w_log_sink_t * sink) {
    FILE * handle = w_log_sink_open_file(sink->path);

    if (handle == NULL) {
        sink->open_errno = errno;
        return -1;
    }

    sink->handle = handle;
    sink->open_errno = 0;
    return 0;
}

static int reconcile_handle_locked(w_log_sink_t * sink) {
    if (path_matches_handle(sink)) {
        return 0;
    }

    if (sink->handle != NULL) {
        (void)fclose(sink->handle);
        sink->handle = NULL;
    }

    if (open_handle_locked(sink) != 0) {
        return -1;
    }

    sink->generation++;
    return 0;
}

static int ensure_handle_locked(w_log_sink_t * sink) {
    if (sink->handle == NULL) {
        return open_handle_locked(sink);
    }

    if (!path_matches_handle(sink)) {
        return reconcile_handle_locked(sink);
    }

    return 0;
}

#ifndef WIN32
static int write_all_fd(int fd, const unsigned char * data, size_t length) {
    while (length > 0) {
        ssize_t written = write(fd, data, length);

        if (written < 0 && errno == EINTR) {
            continue;
        }

        if (written <= 0) {
            return -1;
        }

        data += (size_t)written;
        length -= (size_t)written;
    }

    return 0;
}
#endif

static int flush_buffer_locked(w_log_sink_t * sink) {
    size_t offset = 0;

    if (sink->buffered == 0) {
        return 0;
    }

    if (ensure_handle_locked(sink) != 0) {
        return -1;
    }

#ifdef WIN32
    if (fwrite(sink->buffer, 1, sink->buffered, sink->handle) != sink->buffered ||
        fflush(sink->handle) != 0) {
        sink->open_errno = errno;
        if (sink->handle != NULL) {
            (void)fclose(sink->handle);
            sink->handle = NULL;
        }
        return -1;
    }
#else
    while (offset < sink->buffered) {
        ssize_t written = write(fileno(sink->handle), sink->buffer + offset, sink->buffered - offset);

        if (written < 0 && errno == EINTR) {
            continue;
        }

        if (written <= 0) {
            sink->open_errno = errno;
            if (offset > 0) {
                memmove(sink->buffer, sink->buffer + offset, sink->buffered - offset);
                sink->buffered -= offset;
            }
            if (sink->handle != NULL) {
                (void)fclose(sink->handle);
                sink->handle = NULL;
            }
            return -1;
        }

        offset += (size_t)written;
    }

    sink->buffered = 0;

    if (fflush(sink->handle) != 0) {
        sink->open_errno = errno;
        (void)fclose(sink->handle);
        sink->handle = NULL;
        return -1;
    }
#endif

    sink->buffered = 0;
    return 0;
}

int w_log_sink_flush_locked(w_log_sink_t * sink) {
    if (sink == NULL) {
        errno = EINVAL;
        return -1;
    }

    return flush_buffer_locked(sink);
}

int w_log_sink_flush(w_log_sink_t * sink) {
    int result;

    if (sink == NULL) {
        errno = EINVAL;
        return -1;
    }

    w_log_sink_lock(sink);
    result = w_log_sink_flush_locked(sink);
    w_log_sink_unlock(sink);
    return result;
}

int w_log_sink_write_locked(w_log_sink_t * sink, const void * data, size_t length) {
    if (sink == NULL || data == NULL) {
        errno = EINVAL;
        return -1;
    }

    if (length == 0) {
        return 0;
    }

    if (length > sink->buffer_capacity) {
        if (w_log_sink_flush_locked(sink) != 0 || ensure_handle_locked(sink) != 0) {
            return -1;
        }

#ifdef WIN32
        if (fwrite(data, 1, length, sink->handle) != length) {
            sink->open_errno = errno;
            return -1;
        }
#else
        if (write_all_fd(fileno(sink->handle), data, length) != 0) {
            sink->open_errno = errno;
            return -1;
        }
#endif
        return 0;
    }

    if (sink->buffered + length > sink->buffer_capacity && w_log_sink_flush_locked(sink) != 0) {
        return -1;
    }

    memcpy(sink->buffer + sink->buffered, data, length);
    sink->buffered += length;
    return 0;
}

int w_log_sink_write(w_log_sink_t * sink, const void * data, size_t length) {
    int result;

    if (sink == NULL || data == NULL) {
        errno = EINVAL;
        return -1;
    }

    w_log_sink_lock(sink);
    result = w_log_sink_write_locked(sink, data, length);
    w_log_sink_unlock(sink);
    return result;
}

int w_log_sink_printf_locked(w_log_sink_t * sink, const char * format, ...) {
    va_list args;
    va_list args_copy;
    char * text;
    int required;
    int result;

    if (sink == NULL || format == NULL) {
        errno = EINVAL;
        return -1;
    }

    va_start(args, format);
    va_copy(args_copy, args);
    required = vsnprintf(NULL, 0, format, args);
    va_end(args);

    if (required < 0) {
        va_end(args_copy);
        return -1;
    }

    text = malloc((size_t)required + 1);
    if (text == NULL) {
        va_end(args_copy);
        errno = ENOMEM;
        return -1;
    }

    (void)vsnprintf(text, (size_t)required + 1, format, args_copy);
    va_end(args_copy);

    result = w_log_sink_write_locked(sink, text, (size_t)required);
    free(text);
    return result;
}

uint64_t w_log_sink_generation(w_log_sink_t * sink) {
    uint64_t generation;

    if (sink == NULL) {
        return 0;
    }

    w_log_sink_lock(sink);
    generation = sink->generation;
    w_log_sink_unlock(sink);
    return generation;
}

int w_log_sink_rotate(w_log_sink_t * sink, const char * archive_path) {
    int result = W_LOG_SINK_FAILED;

    if (sink == NULL || archive_path == NULL) {
        errno = EINVAL;
        return W_LOG_SINK_FAILED;
    }

    w_log_sink_lock(sink);

    if (sink->handle != NULL && !path_matches_handle(sink)) {
        if (reconcile_handle_locked(sink) != 0 || w_log_sink_flush_locked(sink) != 0) {
            goto out;
        }
        result = W_LOG_SINK_ABSENT;
        goto out;
    }

    if (w_log_sink_flush_locked(sink) != 0) {
        goto out;
    }

    if (rename_ex(sink->path, archive_path) != 0) {
        int rename_error = errno;
        struct stat source_stat;

        if (rename_error == ENOENT && stat(sink->path, &source_stat) != 0) {
            if (sink->handle != NULL) {
                (void)fclose(sink->handle);
                sink->handle = NULL;
            }
            sink->buffered = 0;

            if (open_handle_locked(sink) != 0) {
                errno = rename_error;
                goto out;
            }

            sink->generation++;
            result = W_LOG_SINK_ABSENT;
        } else {
            errno = rename_error;
        }

        goto out;
    }

    if (sink->handle != NULL) {
        (void)fclose(sink->handle);
        sink->handle = NULL;
    }

    sink->buffered = 0;
    (void)open_handle_locked(sink);
    sink->generation++;
    result = W_LOG_SINK_ROTATED;

out:
    w_log_sink_unlock(sink);
    return result;
}
