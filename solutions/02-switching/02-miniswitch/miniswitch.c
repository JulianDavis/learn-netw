/*
 * miniswitch - a learning Ethernet switch in userspace (reference solution).
 *
 *   miniswitch PORT PORT [PORT...]
 *
 * One AF_PACKET socket per port, a poll() loop, and a MAC table.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_PORTS   16
#define FDB_BUCKETS 256     /* must be a power of two */
#define FDB_WAYS    4       /* entries per bucket */
#define FDB_AGE     30      /* seconds before a learned entry is ignored */
#define FRAME_MAX   65536

struct port {
    char name[IFNAMSIZ];
    int fd;
};

struct fdb_entry {
    uint8_t mac[ETH_ALEN];
    uint8_t valid;
    uint8_t port;           /* index into ports[] */
    time_t seen;            /* monotonic seconds when last learned */
};

static struct port ports[MAX_PORTS];
static int nports;
static struct fdb_entry fdb[FDB_BUCKETS][FDB_WAYS];

static time_t now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

/* Format a MAC address. Two rotating buffers, so two calls fit in one printf. */
static const char *mac_str(const uint8_t *m)
{
    static char buf[2][18];
    static int i;

    i ^= 1;
    snprintf(buf[i], sizeof buf[i], "%02x:%02x:%02x:%02x:%02x:%02x",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf[i];
}

/* FNV-1a over the six address bytes, folded down to a bucket index. */
static unsigned fdb_hash(const uint8_t *mac)
{
    uint32_t h = 2166136261u;

    for (int i = 0; i < ETH_ALEN; i++)
        h = (h ^ mac[i]) * 16777619u;
    return (h ^ (h >> 16)) & (FDB_BUCKETS - 1);
}

/* Port index for `mac`, or -1 if it is unknown or its entry has aged out. */
static int fdb_lookup(const uint8_t *mac)
{
    struct fdb_entry *b = fdb[fdb_hash(mac)];
    time_t t = now();

    for (int i = 0; i < FDB_WAYS; i++) {
        if (!b[i].valid || memcmp(b[i].mac, mac, ETH_ALEN))
            continue;
        if (t - b[i].seen > FDB_AGE) {
            b[i].valid = 0;
            return -1;
        }
        return b[i].port;
    }
    return -1;
}

/* Record that `mac` was seen as a source address on `port`. */
static void fdb_learn(const uint8_t *mac, int port)
{
    struct fdb_entry *b = fdb[fdb_hash(mac)], *slot = NULL;
    time_t t = now();

    for (int i = 0; i < FDB_WAYS; i++) {
        if (b[i].valid && t - b[i].seen > FDB_AGE)
            b[i].valid = 0;                     /* expire lazily */
        if (b[i].valid && !memcmp(b[i].mac, mac, ETH_ALEN)) {
            if (b[i].port != port) {
                printf("moved %s from %s to %s\n", mac_str(mac),
                       ports[b[i].port].name, ports[port].name);
                b[i].port = (uint8_t)port;
            }
            b[i].seen = t;
            return;
        }
        if (!b[i].valid && !slot)
            slot = &b[i];
    }
    if (!slot)
        return;     /* bucket full: this address stays unknown and is flooded */
    memcpy(slot->mac, mac, ETH_ALEN);
    slot->port = (uint8_t)port;
    slot->seen = t;
    slot->valid = 1;
    printf("learned %s on %s\n", mac_str(mac), ports[port].name);
}

static void send_frame(int port, const uint8_t *frame, size_t len)
{
    if (send(ports[port].fd, frame, len, 0) < 0)
        fprintf(stderr, "send on %s: %s\n", ports[port].name, strerror(errno));
}

/*
 * Decide what to do with one frame received on port `in`.
 * Returns 0 when handled, -1 if not implemented.
 */
static int handle_frame(int in, const uint8_t *frame, size_t len, int pkttype)
{
    const struct ethhdr *eth = (const struct ethhdr *)frame;
    int out;

    /* Something on this machine transmitted it on this port; it did not arrive here. */
    if (pkttype == PACKET_OUTGOING)
        return 0;

    /* A group address is never a legal source. Learning it would poison the table. */
    if (eth->h_source[0] & 1)
        return 0;

    fdb_learn(eth->h_source, in);

    /* Broadcast and multicast are always flooded; unicast only when unknown. */
    out = (eth->h_dest[0] & 1) ? -1 : fdb_lookup(eth->h_dest);

    if (out == in)              /* destination is on the segment it came from */
        return 0;
    if (out >= 0) {
        send_frame(out, frame, len);
        return 0;
    }
    for (int i = 0; i < nports; i++)
        if (i != in)
            send_frame(i, frame, len);
    return 0;
}

static int open_port(const char *name)
{
    unsigned ifindex = if_nametoindex(name);
    int fd;

    if (!ifindex) {
        fprintf(stderr, "%s: no such interface\n", name);
        return -1;
    }
    /*
     * Protocol 0: receive nothing until bind() attaches the socket to one
     * interface. Creating it with ETH_P_ALL would queue frames from every
     * interface in the gap before bind().
     */
    fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    struct sockaddr_ll sll = {
        .sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex = (int)ifindex,
    };
    if (bind(fd, (struct sockaddr *)&sll, sizeof sll) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    /* A switch port must accept frames addressed to anyone. */
    struct packet_mreq mr = {
        .mr_ifindex = (int)ifindex,
        .mr_type = PACKET_MR_PROMISC,
    };
    if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr) < 0) {
        perror("PACKET_ADD_MEMBERSHIP");
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    static uint8_t buf[FRAME_MAX];
    struct pollfd pfds[MAX_PORTS];

    if (argc < 3 || argc - 1 > MAX_PORTS) {
        fprintf(stderr, "usage: %s PORT PORT [PORT...]   (2 to %d ports)\n", argv[0], MAX_PORTS);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);   /* keep log lines when stdout is a file */

    for (nports = 0; nports < argc - 1; nports++) {
        struct port *p = &ports[nports];

        snprintf(p->name, sizeof p->name, "%s", argv[nports + 1]);
        p->fd = open_port(p->name);
        if (p->fd < 0)
            return 1;
        pfds[nports].fd = p->fd;
        pfds[nports].events = POLLIN;
    }
    printf("switching between %d ports\n", nports);

    for (;;) {
        if (poll(pfds, (nfds_t)nports, -1) < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            return 1;
        }
        for (int i = 0; i < nports; i++) {
            struct sockaddr_ll from;
            socklen_t fromlen = sizeof from;
            ssize_t n;

            if (!(pfds[i].revents & POLLIN))
                continue;
            n = recvfrom(ports[i].fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
            if (n < ETH_HLEN)
                continue;
            if (handle_frame(i, buf, (size_t)n, from.sll_pkttype) < 0) {
                fprintf(stderr, "miniswitch: not implemented\n");
                return 1;
            }
        }
    }
}
