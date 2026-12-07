/* echod PORT  -- reference solution */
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

static int make_listener(uint16_t port)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port),
                             .sin_addr.s_addr = htonl(INADDR_ANY) };
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);

    if (fd < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0 ||
        bind(fd, (struct sockaddr *)&a, sizeof a) < 0 ||
        listen(fd, 128) < 0) {
        perror("echod: listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void accept_all(int lfd)
{
    for (;;) {
        int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK);
        if (fd < 0)
            return;     /* EAGAIN: the queue is empty. Anything else: try again later. */
        struct conn *c = malloc(sizeof *c);
        if (!c) {
            close(fd);
            continue;
        }
        c->fd = fd;
        c->off = c->len = 0;
        struct epoll_event ev = { .events = EPOLLIN, .data.ptr = c };
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0)
            conn_close(c);
    }
}

/* Write as much of the buffer as the socket takes. Afterwards either the
 * buffer is empty and we wait for input again, or it is not and we wait for
 * the socket to become writable. */
static void conn_flush(struct conn *c)
{
    while (c->off < c->len) {
        ssize_t n = send(c->fd, c->buf + c->off, c->len - c->off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                want(c, EPOLLOUT);
                return;
            }
            if (errno == EINTR)
                continue;
            conn_close(c);
            return;
        }
        c->off += n;
    }
    c->off = c->len = 0;
    want(c, EPOLLIN);
}

/* Only called while the buffer is empty. */
static void conn_readable(struct conn *c)
{
    ssize_t n = recv(c->fd, c->buf, sizeof c->buf, 0);

    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            conn_close(c);
        return;
    }
    if (n == 0) {       /* the client has finished sending, and we owe it nothing */
        conn_close(c);
        return;
    }
    c->off = 0;
    c->len = n;
    conn_flush(c);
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
