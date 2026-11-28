/*
 * miniswitch - a learning Ethernet switch in userspace.
 *
 *   miniswitch PORT PORT [PORT...]
 *
 * One AF_PACKET socket per port, a poll() loop, and a MAC table.
 * The plumbing is done. You write fdb_lookup(), fdb_learn() and handle_frame().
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

/*
 * The MAC table: FDB_BUCKETS buckets of FDB_WAYS entries each, the layout
 * switch chips use. fdb_hash(mac) picks the bucket; an address can only ever
 * live in one of that bucket's FDB_WAYS slots.
 */
struct fdb_entry {
    uint8_t mac[ETH_ALEN];
    uint8_t valid;
    uint8_t port;           /* index into ports[] */
    time_t seen;            /* monotonic seconds when last learned */
};

static struct port ports[MAX_PORTS];
static int nports;
static struct fdb_entry fdb[FDB_BUCKETS][FDB_WAYS];

/* Monotonic time in seconds. Wall-clock time can jump; never age entries with it. */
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

/*
 * TODO 1: return the port index for `mac`, or -1 if it is not in the table.
 *
 * Look only in bucket fdb[fdb_hash(mac)]. An entry whose `seen` is more than
 * FDB_AGE seconds old must be treated as absent (and may be invalidated).
 */
static int fdb_lookup(const uint8_t *mac)
{
    (void)mac;
    return -1;
}

/*
 * TODO 2: record that `mac` was seen as a source address on `port`.
 *
 *  - Already in the bucket on the same port: refresh `seen`.
 *  - Already in the bucket on another port: update it and print
 *        moved <mac> from <old port name> to <new port name>
 *  - Not present: take a free (or expired) slot and print
 *        learned <mac> on <port name>
 *  - Bucket full of live entries: give up. What happens to traffic for this
 *    address then? (That is the weakness MAC flooding exploits.)
 *
 * Use mac_str() and ports[i].name for the messages; the checker looks for
 * exactly those formats.
 */
static void fdb_learn(const uint8_t *mac, int port)
{
    (void)mac;
    (void)port;
}

/* Transmit a frame out of one port. */
static void send_frame(int port, const uint8_t *frame, size_t len)
{
    if (send(ports[port].fd, frame, len, 0) < 0)
        fprintf(stderr, "send on %s: %s\n", ports[port].name, strerror(errno));
}

/*
 * TODO 3: decide what to do with one frame received on port `in`.
 * `pkttype` is sll_pkttype from recvfrom(). Return 0 once implemented.
 *
 *  1. Ignore frames this machine transmitted on the port. How can you tell?
 *     What would happen if you treated them as received?
 *  2. Drop frames whose source MAC has the group bit set.
 *  3. Learn the source address.
 *  4. Broadcast or multicast destination: flood.
 *  5. Unicast: look it up. Unknown: flood. Known on `in`: drop.
 *     Known elsewhere: send to that port only.
 *
 * Flood means every port except `in`. The Ethernet header is a
 * struct ethhdr (h_dest, h_source, h_proto) at the start of `frame`.
 */
static int handle_frame(int in, const uint8_t *frame, size_t len, int pkttype)
{
    (void)in;
    (void)frame;
    (void)len;
    (void)pkttype;
    /* The next line only keeps the compiler quiet about unused helpers. Delete it. */
    (void)fdb; (void)now; (void)mac_str; (void)fdb_hash; (void)fdb_lookup; (void)fdb_learn; (void)send_frame;
    return -1;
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
     * interface in the gap before bind(), and they would later look as if
     * they had arrived on this port.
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
