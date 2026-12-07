/* bfind ADDR [IFACE]
 *
 * Find the devices on a network: send the 8-byte datagram "DISCOVER" to
 * ADDR, UDP port 4000, and list who answers within one second. Each device
 * answers with its name, from its own unicast address. One line per answer
 * on stdout, sorted by address:
 *
 *   10.7.1.23 cam-7f3a
 *   10.7.1.57 cam-02c1
 *
 * ADDR is normally a broadcast address: 255.255.255.255 (this link only) or
 * the broadcast address of a subnet such as 10.7.1.255. With IFACE the socket
 * is tied to that interface, which is how you choose the link a limited
 * broadcast goes out of.
 *
 * Exit status 0 if anything answered, 1 if nothing did.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>             /* IFNAMSIZ */
#include <netinet/in.h>
#include <sys/socket.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PORT        4000
#define QUERY       "DISCOVER"
#define WAIT_MS     1000
#define MAX_REPLIES 64
#define NAME_MAX_   63

struct reply {
    struct in_addr addr;
    char name[NAME_MAX_ + 1];
};

static long long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int by_addr(const void *a, const void *b)
{
    uint32_t x = ntohl(((const struct reply *)a)->addr.s_addr);
    uint32_t y = ntohl(((const struct reply *)b)->addr.s_addr);

    return x < y ? -1 : x > y;
}

/* A UDP socket that is allowed to send to broadcast addresses and, if iface
 * is not NULL, sends and receives on that interface only. */
static int open_socket(const char *iface)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int on = 1;

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    /* Without this, sendto() to a broadcast address fails with EACCES. The
     * option changes nothing on the wire: it is a guard against programs
     * broadcasting by accident. */
    if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) < 0) {
        perror("SO_BROADCAST");
        goto fail;
    }
    /* 255.255.255.255 says "this link" without saying which one. The kernel
     * picks the interface of the default route; SO_BINDTODEVICE overrides
     * the route lookup. */
    if (iface && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, strlen(iface) + 1) < 0) {
        perror("SO_BINDTODEVICE");
        goto fail;
    }
    return fd;
fail:
    close(fd);
    return -1;
}

/* Receive answers for WAIT_MS milliseconds. Returns how many were stored. */
static int collect(int fd, struct reply *out, int max)
{
    long long deadline = now_ms() + WAIT_MS;
    int n = 0;

    while (n < max) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        long long left = deadline - now_ms();
        ssize_t len;

        if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
            break;
        /* The socket is not connect()ed, on purpose: the answers come from
         * the devices' own addresses, not from the address we sent to, and a
         * connected UDP socket only accepts datagrams from its peer. */
        len = recvfrom(fd, out[n].name, NAME_MAX_, 0, (struct sockaddr *)&from, &flen);
        if (len <= 0)
            continue;
        out[n].name[len] = '\0';
        out[n].name[strcspn(out[n].name, "\r\n")] = '\0';
        out[n].addr = from.sin_addr;
        n++;
    }
    return n;
}

int main(int argc, char **argv)
{
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(PORT) };
    static struct reply replies[MAX_REPLIES];
    char text[INET_ADDRSTRLEN];
    int fd, n;

    if (argc < 2 || argc > 3 || inet_pton(AF_INET, argv[1], &dst.sin_addr) != 1 ||
        (argc == 3 && strlen(argv[2]) >= IFNAMSIZ)) {
        fprintf(stderr, "usage: %s ADDR [IFACE]\n", argv[0]);
        return 2;
    }
    fd = open_socket(argc == 3 ? argv[2] : NULL);
    if (fd < 0)
        return 2;
    if (sendto(fd, QUERY, strlen(QUERY), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto");
        return 2;
    }
    n = collect(fd, replies, MAX_REPLIES);
    close(fd);

    qsort(replies, n, sizeof(replies[0]), by_addr);
    for (int i = 0; i < n; i++)
        printf("%s %s\n", inet_ntop(AF_INET, &replies[i].addr, text, sizeof(text)), replies[i].name);
    return n > 0 ? 0 : 1;
}
