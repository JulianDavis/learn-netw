/* echod PORT
 *
 * A TCP echo server for any number of clients at once, in one thread, with
 * epoll and non-blocking sockets. Whatever a client sends is sent back to it.
 * When a client has finished sending (it closes, or half-closes with
 * shutdown(SHUT_WR)), everything it sent is still echoed, and then the server
 * closes that connection.
 *
 * Requirements the checks test:
 *   - listens on PORT on every address, and can be restarted immediately
 *   - a silent or slow client never delays the others
 *   - a client that sends a lot before it reads gets every byte back: nothing
 *     may be dropped when the socket will not take more, and the server must
 *     not block waiting for it
 *   - no CPU is used while nothing happens
 *   - a client that resets its connection takes down that connection only
 *
 * The event loop in main() and the small helpers are done. Implement the four
 * TODO functions. `man 7 epoll`, `man 2 accept4`, `man 7 socket`, `man 7 tcp`.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BUFSZ 65536
#define MAX_EVENTS 64

/* One client. buf[off..len) has been read from it and not yet written back. */
struct conn {
    int fd;
    size_t off, len;
    char buf[BUFSZ];
};

static int epfd;

/* Tell epoll which events we want for this connection from now on. */
static void want(struct conn *c, uint32_t events)
{
    struct epoll_event ev = { .events = events, .data.ptr = c };
    epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

static void conn_close(struct conn *c)
{
    close(c->fd);       /* closing the descriptor also removes it from the epoll set */
    free(c);
}

/* ---- TODO 1: the listening socket -------------------------------------------
 * socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0); SO_REUSEADDR; bind() to
 * INADDR_ANY and `port`; listen(). Return the descriptor, or -1 after
 * printing why (perror).
 *
 * The listener must be non-blocking too: a connection that epoll announced
 * can be gone again by the time accept() is called.
 * -------------------------------------------------------------------------- */
static int make_listener(uint16_t port)
{
    (void)port;
    fprintf(stderr, "echod: make_listener: not implemented\n");
    return -1;
}

/* ---- TODO 2: take every waiting connection ----------------------------------
 * Call accept4(lfd, NULL, NULL, SOCK_NONBLOCK) until it fails (EAGAIN means
 * the queue is empty). For each new descriptor: malloc a struct conn, set fd
 * and off = len = 0, and add it to the epoll set with EPOLL_CTL_ADD,
 * events = EPOLLIN, data.ptr = the conn.
 * -------------------------------------------------------------------------- */
static void accept_all(int lfd)
{
    (void)lfd;
}

/* ---- TODO 3: write what we owe ----------------------------------------------
 * Send buf[off..len) with send(..., MSG_NOSIGNAL), advancing off by what was
 * accepted; a send() may take only part of it.
 *   - Everything written: off = len = 0 and want(c, EPOLLIN).
 *   - EAGAIN / EWOULDBLOCK: the socket is full. want(c, EPOLLOUT) and return;
 *     the event loop calls this function again when there is room. Do not ask
 *     for EPOLLIN meanwhile: there is nowhere to put more input.
 *   - Any other error: conn_close(c).
 * Ask for EPOLLOUT only while there is something to write. A socket with room
 * is always "writable", and the loop would spin.
 * -------------------------------------------------------------------------- */
static void conn_flush(struct conn *c)
{
    (void)c; (void)want; (void)conn_close;
}

/* ---- TODO 4: the client sent something --------------------------------------
 * Only called while the buffer is empty. recv() into buf:
 *   n > 0   off = 0, len = n, then conn_flush(c)
 *   n == 0  the client is done (FIN) and nothing is owed: conn_close(c)
 *   n < 0   EAGAIN / EWOULDBLOCK / EINTR: nothing to do; else conn_close(c)
 * -------------------------------------------------------------------------- */
static void conn_readable(struct conn *c)
{
    (void)c; (void)conn_flush;
}

int main(int argc, char **argv)
{
    if (argc != 2 || atoi(argv[1]) <= 0) {
        fprintf(stderr, "usage: %s PORT\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);

    int lfd = make_listener(atoi(argv[1]));
    if (lfd < 0)
        return 1;
    epfd = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.ptr = NULL };    /* NULL marks the listener */
    if (epfd < 0 || epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev) < 0) {
        perror("echod: epoll");
        return 1;
    }

    for (;;) {
        struct epoll_event evs[MAX_EVENTS];
        int n = epoll_wait(epfd, evs, MAX_EVENTS, -1);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("echod: epoll_wait");
            return 1;
        }
        for (int i = 0; i < n; i++) {
            struct conn *c = evs[i].data.ptr;

            if (!c)
                accept_all(lfd);
            else if (evs[i].events & (EPOLLERR | EPOLLHUP))
                conn_close(c);
            else if (evs[i].events & EPOLLOUT)
                conn_flush(c);
            else if (evs[i].events & EPOLLIN)
                conn_readable(c);
        }
    }
}
