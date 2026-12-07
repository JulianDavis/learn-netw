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
 *
 * main(), the sorting and the output are done. Implement the two TODO
 * functions.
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

/* TODO 1: return a UDP socket that is allowed to send to broadcast addresses
 * and, if iface is not NULL, sends and receives on that interface only.
 *
 *   - SO_BROADCAST (level SOL_SOCKET, an int set to 1). Run the program once
 *     without it and look at the errno sendto() gives you.
 *   - SO_BINDTODEVICE (level SOL_SOCKET): the value is the interface name as
 *     a string, the length includes its terminating NUL.
 *
 * Return -1 after printing a message if anything fails.
 */
static int open_socket(const char *iface)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    (void)iface;
    if (fd < 0)
        perror("socket");
    return fd;
}

/* TODO 2: receive answers until WAIT_MS milliseconds have passed since this
 * function was called, or `max` answers are stored. Return how many.
 *
 *   - poll() with the time that is left (now_ms() is above), then recvfrom()
 *     so that you learn who answered: the answers come from the devices' own
 *     addresses, not from the address the query went to. For the same reason
 *     the socket must not be connect()ed: a connected UDP socket only accepts
 *     datagrams from its peer.
 *   - Store the sender's address in out[n].addr and the payload, as a
 *     NUL-terminated string of at most NAME_MAX_ bytes, in out[n].name.
 *   - Do not stop at the first answer: wait out the whole second.
 */
static int collect(int fd, struct reply *out, int max)
{
    (void)fd; (void)out; (void)max; (void)now_ms;
    return 0;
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
