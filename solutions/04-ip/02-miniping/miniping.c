/* miniping DST [COUNT] -- reference solution.
 *
 * Send COUNT (default 3) ICMP echo requests to DST over a raw socket, one at
 * a time, and report what comes back for each:
 *
 *   64 bytes from 10.4.20.2: icmp_seq=1 ttl=63 time=0.071 ms
 *   From 10.4.2.1 icmp_seq=1 Destination unreachable (code 0)
 *   icmp_seq=1 timeout
 *
 * Exit status 0 if at least one echo reply arrived, 1 otherwise.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/ip.h>         /* struct iphdr */
#include <netinet/ip_icmp.h>    /* struct icmphdr, ICMP_* */
#include <sys/socket.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PAYLOAD 56              /* bytes after the 8-byte ICMP header, like ping */
#define TIMEOUT_MS 1000

/* The Internet checksum (RFC 1071): one's-complement sum of 16-bit words,
 * complemented. The words are read in memory order, so the result is already
 * in network byte order and is stored without htons(). */
static uint16_t in_cksum(const void *data, size_t len)
{
    const uint8_t *p = data;
    uint32_t sum = 0;

    for (; len > 1; p += 2, len -= 2) {
        uint16_t w;
        memcpy(&w, p, 2);
        sum += w;
    }
    if (len) {                  /* odd length: pad with a zero byte */
        uint16_t w = 0;
        memcpy(&w, p, 1);
        sum += w;
    }
    while (sum >> 16)           /* fold the carries back in */
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s DST [COUNT]\n", argv[0]);
        return 2;
    }
    struct sockaddr_in dst = { .sin_family = AF_INET };
    if (inet_pton(AF_INET, argv[1], &dst.sin_addr) != 1) {
        fprintf(stderr, "bad address: %s\n", argv[1]);
        return 2;
    }
    int count = argc == 3 ? atoi(argv[2]) : 3;

    /* A raw ICMP socket: we write the ICMP message, the kernel prepends the IP
     * header. On receive we get every ICMP packet the host receives, IP
     * header included. */
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) { perror("socket"); return 1; }

    setvbuf(stdout, NULL, _IOLBF, 0);
    uint16_t id = htons(getpid() & 0xffff);
    int replies = 0;

    for (int seq = 1; seq <= count; seq++) {
        /* ---- build and send the echo request ---- */
        uint8_t pkt[sizeof(struct icmphdr) + PAYLOAD];
        struct icmphdr *req = (struct icmphdr *)pkt;

        memset(pkt, 0, sizeof pkt);
        req->type = ICMP_ECHO;
        req->code = 0;
        req->un.echo.id = id;
        req->un.echo.sequence = htons(seq);
        for (int i = 0; i < PAYLOAD; i++)
            pkt[sizeof *req + i] = (uint8_t)i;
        req->checksum = 0;
        req->checksum = in_cksum(pkt, sizeof pkt);

        double sent = now_ms();
        if (sendto(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
            perror("sendto");
            return 1;
        }

        /* ---- wait for the answer to this request ---- */
        int done = 0;
        while (!done) {
            int left = (int)(sent + TIMEOUT_MS - now_ms());
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            if (left <= 0 || poll(&pfd, 1, left) <= 0)
                break;

            uint8_t buf[1500];
            struct sockaddr_in from;
            socklen_t flen = sizeof from;
            ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
            if (n < (ssize_t)sizeof(struct iphdr))
                continue;

            /* The buffer starts with the IP header; its length is in ihl. */
            struct iphdr *ip = (struct iphdr *)buf;
            size_t iphl = ip->ihl * 4;
            if ((size_t)n < iphl + sizeof(struct icmphdr))
                continue;
            struct icmphdr *icmp = (struct icmphdr *)(buf + iphl);
            size_t icmplen = n - iphl;
            char src[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &from.sin_addr, src, sizeof src);

            if (icmp->type == ICMP_ECHOREPLY) {
                /* Every raw ICMP socket sees every reply: keep only ours. */
                if (icmp->un.echo.id != id || ntohs(icmp->un.echo.sequence) != seq)
                    continue;
                printf("%zu bytes from %s: icmp_seq=%d ttl=%d time=%.3f ms\n",
                       icmplen, src, seq, ip->ttl, now_ms() - sent);
                replies++;
                done = 1;
            } else if (icmp->type == ICMP_DEST_UNREACH) {
                /* An error quotes the packet that caused it: after the 8-byte
                 * ICMP header come the original IP header and at least the
                 * first 8 bytes of its payload, which is our echo header. */
                uint8_t *q = (uint8_t *)icmp + sizeof *icmp;
                size_t qlen = icmplen - sizeof *icmp;
                if (qlen < sizeof(struct iphdr))
                    continue;
                struct iphdr *qip = (struct iphdr *)q;
                size_t qhl = qip->ihl * 4;
                if (qip->protocol != IPPROTO_ICMP || qlen < qhl + sizeof(struct icmphdr))
                    continue;
                struct icmphdr *qicmp = (struct icmphdr *)(q + qhl);
                if (qicmp->type != ICMP_ECHO || qicmp->un.echo.id != id ||
                    ntohs(qicmp->un.echo.sequence) != seq)
                    continue;
                printf("From %s icmp_seq=%d Destination unreachable (code %d)\n",
                       src, seq, icmp->code);
                done = 1;
            }
        }
        if (!done)
            printf("icmp_seq=%d timeout\n", seq);
    }
    close(fd);
    return replies ? 0 : 1;
}
