/* sntp SERVER
 *
 * Ask the NTP server at the IPv4 address SERVER what time it is, once, and
 * print how far this machine's clock is from the server's and how long the
 * round trip took:
 *
 *   stratum 2
 *   refid 10.14.99.7
 *   offset +1234.567891
 *   delay 0.100312
 *
 * offset is in seconds, positive when the server's clock is ahead of ours;
 * delay is the time the two datagrams spent on the network. refid is the
 * reference ID: four characters for a stratum 1 server, an IPv4 address
 * for the others.
 *
 * A server that refuses with a kiss-o'-death gets one line, `kiss RATE`
 * (or whatever its code is), and exit status 2. Exit status 0 with an
 * answer, 1 without a usable one.
 *
 * The clock is only read, never set.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define NTP_PORT    123
#define NTP_VERSION 4
#define MODE_CLIENT 3
#define MODE_SERVER 4
#define LI_UNSYNC   3           /* leap indicator: "my clock is not synchronised" */
#define NTP_EPOCH   2208988800u /* seconds from 1900-01-01 to 1970-01-01 */
#define TIMEOUT_MS  2000

/* Results of check_reply(). */
#define RES_IGNORE (-1)           /* not an answer to our request: keep waiting */
#define RES_OK     0
#define RES_KOD    1              /* kiss-o'-death */
#define RES_UNSYNC 2              /* the server has no time to give */

/* RFC 5905 figure 8, without extensions: 48 bytes. Everything big-endian.
 * A timestamp is 64 bits: seconds since 1900 and a binary fraction of a
 * second, here as two 32-bit halves. */
struct ntp_packet {
    uint8_t  li_vn_mode;        /* leap indicator (2 bits), version (3), mode (3) */
    uint8_t  stratum;           /* 1: has a reference clock; 2..15: steps from one; 0: kiss-o'-death */
    int8_t   poll;
    int8_t   precision;
    uint32_t root_delay;
    uint32_t root_dispersion;
    uint8_t  refid[4];
    uint32_t ref_s, ref_f;      /* when the server's clock was last set */
    uint32_t org_s, org_f;      /* origin: the client's transmit timestamp, copied back */
    uint32_t rx_s, rx_f;        /* receive: when the request reached the server */
    uint32_t tx_s, tx_f;        /* transmit: when this packet left its sender */
} __attribute__((packed));

_Static_assert(sizeof(struct ntp_packet) == 48, "struct ntp_packet must be 48 bytes");

/* The two halves of a timestamp from a packet, as one 64-bit number in
 * host byte order: 32.32 fixed point, in units of 2^-32 seconds. */
static uint64_t ts64(uint32_t s, uint32_t f)
{
    return (uint64_t)ntohl(s) << 32 | ntohl(f);
}

/* The system clock as an NTP timestamp. */
static uint64_t ntp_now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_REALTIME, &ts);
    /* nanoseconds to units of 2^-32 s: * 2^32 / 10^9, in 64 bits */
    return ((uint64_t)ts.tv_sec + NTP_EPOCH) << 32 | ((uint64_t)ts.tv_nsec << 32) / 1000000000u;
}

/* A client request: version 4, mode 3, our clock in the transmit timestamp. */
static void build_request(struct ntp_packet *p, uint64_t t1)
{
    memset(p, 0, sizeof(*p));
    p->li_vn_mode = NTP_VERSION << 3 | MODE_CLIENT;
    p->tx_s = htonl((uint32_t)(t1 >> 32));
    p->tx_f = htonl((uint32_t)t1);
}

/* Is the datagram a usable answer to the request we sent at t1? */
static int check_reply(const uint8_t *buf, size_t len, uint64_t t1)
{
    const struct ntp_packet *p = (const struct ntp_packet *)buf;

    if (len < sizeof(*p))
        return RES_IGNORE;
    if ((p->li_vn_mode & 7) != MODE_SERVER)
        return RES_IGNORE;
    /* The server copies our transmit timestamp into the origin field. That
     * is what ties the answer to the request: a late answer to an earlier
     * request, or one made up by somebody who did not see the request,
     * does not have it. */
    if (ts64(p->org_s, p->org_f) != t1)
        return RES_IGNORE;
    if (p->stratum == 0)
        return RES_KOD;
    if (p->li_vn_mode >> 6 == LI_UNSYNC || ts64(p->tx_s, p->tx_f) == 0)
        return RES_UNSYNC;
    return RES_OK;
}

/* t1: request sent (our clock)      t2: request received (server's clock)
 * t4: answer received (our clock)   t3: answer sent (server's clock) */
static void compute(uint64_t t1, uint64_t t2, uint64_t t3, uint64_t t4, double *offset, double *delay)
{
    const double unit = 4294967296.0;           /* 2^32 */
    /* Subtract first, in 64-bit integers, and convert the differences. A
     * timestamp has 64 significant bits and a double holds 53; a difference
     * is small. Unsigned subtraction also comes out right across the wrap
     * of the seconds field in 2036. */
    int64_t out = (int64_t)(t2 - t1);           /* offset + time on the way there */
    int64_t back = (int64_t)(t3 - t4);          /* offset - time on the way back */
    int64_t total = (int64_t)(t4 - t1);         /* everything, by our clock */
    int64_t held = (int64_t)(t3 - t2);          /* the server's own time, by its clock */

    *offset = ((double)out + (double)back) / 2 / unit;
    *delay = ((double)total - (double)held) / unit;
}

/* Send one request and wait for the answer. Returns what check_reply()
 * said about it (RES_OK, RES_KOD, RES_UNSYNC) with the packet in *reply, *t1
 * and *t4 set; or RES_IGNORE if nothing usable came in TIMEOUT_MS. */
static int exchange(struct in_addr server, struct ntp_packet *reply, uint64_t *t1, uint64_t *t4)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(NTP_PORT), .sin_addr = server };
    struct ntp_packet req;
    struct timespec start, now;
    uint8_t buf[1024];
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int result = RES_IGNORE;

    if (fd < 0)
        return RES_IGNORE;
    /* Connected: the kernel drops datagrams from any other address. */
    if (connect(fd, (struct sockaddr *)&to, sizeof(to)) < 0)
        goto out;
    *t1 = ntp_now();                            /* as late as possible before the send */
    build_request(&req, *t1);
    if (send(fd, &req, sizeof(req), 0) < 0)
        goto out;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        long left;
        ssize_t n;

        clock_gettime(CLOCK_MONOTONIC, &now);
        left = TIMEOUT_MS - ((now.tv_sec - start.tv_sec) * 1000L + (now.tv_nsec - start.tv_nsec) / 1000000L);
        if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
            break;
        n = recv(fd, buf, sizeof(buf), 0);
        *t4 = ntp_now();                        /* as early as possible after the receive */
        if (n < 0)
            break;
        result = check_reply(buf, (size_t)n, *t1);
        if (result != RES_IGNORE) {
            memcpy(reply, buf, sizeof(*reply));
            break;
        }
    }
out:
    close(fd);
    return result;
}

int main(int argc, char **argv)
{
    struct ntp_packet r;
    struct in_addr server;
    uint64_t t1, t4;
    double offset, delay;
    int rc;

    if (argc != 2 || !inet_aton(argv[1], &server)) {
        fprintf(stderr, "usage: %s SERVER\n", argv[0]);
        return 1;
    }
    rc = exchange(server, &r, &t1, &t4);
    if (rc == RES_KOD) {
        printf("kiss %.4s\n", (const char *)r.refid);
        return 2;
    }
    if (rc == RES_UNSYNC) {
        fprintf(stderr, "sntp: %s is not synchronised\n", argv[1]);
        return 1;
    }
    if (rc != RES_OK) {
        fprintf(stderr, "sntp: no usable answer from %s\n", argv[1]);
        return 1;
    }
    compute(t1, ts64(r.rx_s, r.rx_f), ts64(r.tx_s, r.tx_f), t4, &offset, &delay);
    printf("stratum %u\n", r.stratum);
    if (r.stratum == 1)
        printf("refid %.4s\n", (const char *)r.refid);
    else
        printf("refid %u.%u.%u.%u\n", r.refid[0], r.refid[1], r.refid[2], r.refid[3]);
    printf("offset %+.6f\n", offset);
    printf("delay %.6f\n", delay);
    return 0;
}
