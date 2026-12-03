/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef WIN32

#include <poll.h>
#include "shared.h"
#include "agentd.h"
#include "os_net/os_net.h"

#ifdef WAZUH_UNIT_TESTING
#define STATIC
#else
#define STATIC static
#endif

#define STOP_POLL_SLICE_MS 100

/* The limit in use; unit tests shorten it */
STATIC unsigned int stop_deadline_s = AGENT_STOP_DEADLINE_S;

void wait_for_stop_to_exit(void) {
    while (SIGShutdownRequested()) {
        sleep(1);
    }
}

/* Reads and drops what the manager still sends. Returns 1 once it closed the connection, 0 when there is nothing
 * more to read yet, and -1 on an error such as a reset. */
STATIC int drain_until_closed(int sock) {
    char discard[OS_SIZE_1024];
    ssize_t len;

    while (len = recv(sock, discard, sizeof(discard), 0), len > 0) {}

    if (len == 0) {
        return 1;
    }
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
}

/* Sends FIN after the queued data and makes the socket non-blocking, so the wait that follows keeps its own
 * bound. Returns -1 when either fails. */
static int half_close_nonblocking(int sock) {
    int flags = fcntl(sock, F_GETFL, 0);

    if (shutdown(sock, SHUT_WR) < 0 || flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        mdebug1("Cannot half-close the connection to the server: %s (%d)", strerror(errno), errno);
        return -1;
    }
    return 0;
}

/* Waits for the manager to close its end. Returns 1 once it closed, 0 when the deadline passed, and -1 on an
 * error such as a reset. */
static int wait_server_eof(int sock, time_t deadline) {
    struct pollfd pfd = { .fd = sock, .events = POLLIN };
    int closed = 0;

    /* Polls at least once, also when the deadline has already passed */
    do {
        if (poll(&pfd, 1, STOP_POLL_SLICE_MS) > 0) {
            closed = drain_until_closed(sock);
        }
    } while (closed == 0 && w_get_monotonic_time() < deadline);
    return closed;
}

/* Half-closes the connection and waits for the manager to close its end, which it does once it has read from
 * the socket everything sent before. Returns as wait_server_eof(), and -1 when the half-close fails. */
STATIC int wait_server_close(int sock, time_t deadline) {
    return half_close_nonblocking(sock) < 0 ? -1 : wait_server_eof(sock, deadline);
}

static void log_close_wait(int closed) {
    switch (closed) {
    case 1:
        mdebug1("The server closed the connection after the agent stop message.");
        break;
    case 0:
        mwarn("The server did not close the connection within %u seconds of the stop: "
              "the agent stop message may not reach it.", stop_deadline_s);
        break;
    default:
        mwarn("The connection to the server failed after the agent stop message: it may not reach the server.");
        break;
    }
}

void notify_server_of_agent_stop(void) {
    time_t deadline = w_get_monotonic_time() + stop_deadline_s;
    int sock;

    /* Kept until the process exits: no thread sends after the stop message, and the main thread can't reconnect
     * when the manager closes the connection, since connect_server() takes the same mutex. The server in use
     * only changes under it too, so the protocol read below is the one the message went out on. */
    send_mutex_lock();
    send_agent_stopped_message();

    if (agt->server[agt->rip_id].protocol == IPPROTO_UDP) {
        return;
    }

    /* A send that found or left the connection dead has closed it: there is nothing to wait for */
    if (sock = atomic_int_get(&agt->sock), sock >= 0) {
        log_close_wait(wait_server_close(sock, deadline));
    }
}

#endif /* !WIN32 */
