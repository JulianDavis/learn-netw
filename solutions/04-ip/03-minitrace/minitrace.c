/* minitrace DST [MAX_TTL] -- reference solution.
 *
 * Classic UDP traceroute, one probe per hop. For ttl = 1, 2, ... send a UDP
 * datagram to DST, port 33434 + ttl, with that TTL, and wait up to a second
 * for the ICMP error it provokes:
 *
 *   1 10.4.3.1 0.052 ms        time exceeded from a router on the path
 *   2 *                        nothing came back for this TTL
 *   4 10.4.33.2 0.101 ms       destination unreachable: the probe arrived
 *
 * Stop after the hop that answered "destination unreachable". Exit status 0
 * if the destination was reached, 1 if MAX_TTL (default 30) ran out first.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/ip.h>         /* struct iphdr */
#include <netinet/ip_icmp.h>    /* struct icmphdr, ICMP_* */
#include <netinet/udp.h>        /* struct udphdr */
#include <sys/socket.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BASE_PORT 33434
#define TIMEOUT_MS 1000

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s DST [MAX_TTL]\n", argv[0]);
        return 2;
    }
    struct sockaddr_in dst = { .sin_family = AF_INET };
    if (inet_pton(AF_INET, argv[1], &dst.sin_addr) != 1) {
        fprintf(stderr, "bad address: %s\n", argv[1]);
        return 2;
    }
    int max_ttl = argc == 3 ? atoi(argv[2]) : 30;

    /* Probes leave through an ordinary UDP socket; the errors they provoke
     * come back as ICMP, which only a raw socket can read. */
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    int raw = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (udp < 0 || raw < 0) { perror("socket"); return 1; }

    /* Bind to an ephemeral port and read it back: the quoted UDP header in
     * each ICMP error carries it, which is how we recognise our own probes. */
    struct sockaddr_in local = { .sin_family = AF_INET };
    socklen_t llen = sizeof local;
    if (bind(udp, (struct sockaddr *)&local, sizeof local) < 0 ||
        getsockname(udp, (struct sockaddr *)&local, &llen) < 0) {
        perror("bind");
        return 1;
    }
    uint16_t sport = local.sin_port;            /* network byte order */

    setvbuf(stdout, NULL, _IOLBF, 0);

    for (int ttl = 1; ttl <= max_ttl; ttl++) {
        if (setsockopt(udp, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) < 0) {
            perror("IP_TTL");
            return 1;
        }
        uint16_t dport = htons(BASE_PORT + ttl);
        dst.sin_port = dport;

        double sent = now_ms();
        if (sendto(udp, "minitrace", 9, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
            perror("sendto");
            return 1;
        }

        int answered = 0, reached = 0;
        while (!answered) {
            int left = (int)(sent + TIMEOUT_MS - now_ms());
            struct pollfd pfd = { .fd = raw, .events = POLLIN };
            if (left <= 0 || poll(&pfd, 1, left) <= 0)
                break;

            uint8_t buf[1500];
            struct sockaddr_in from;
            socklen_t flen = sizeof from;
            ssize_t n = recvfrom(raw, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
            if (n < (ssize_t)sizeof(struct iphdr))
                continue;

            /* outer IP header, then the ICMP header */
            struct iphdr *ip = (struct iphdr *)buf;
            size_t off = ip->ihl * 4;
            if ((size_t)n < off + sizeof(struct icmphdr))
                continue;
            struct icmphdr *icmp = (struct icmphdr *)(buf + off);
            if (icmp->type != ICMP_TIME_EXCEEDED && icmp->type != ICMP_DEST_UNREACH)
                continue;
            off += sizeof *icmp;

            /* quoted IP header of the packet that caused the error ... */
            if ((size_t)n < off + sizeof(struct iphdr))
                continue;
            struct iphdr *qip = (struct iphdr *)(buf + off);
            if (qip->protocol != IPPROTO_UDP || qip->daddr != dst.sin_addr.s_addr)
                continue;
            off += qip->ihl * 4;

            /* ... and the first 8 bytes of its payload: our UDP header */
            if ((size_t)n < off + sizeof(struct udphdr))
                continue;
            struct udphdr *qudp = (struct udphdr *)(buf + off);
            if (qudp->source != sport || qudp->dest != dport)
                continue;

            char src[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &from.sin_addr, src, sizeof src);
            printf("%d %s %.3f ms\n", ttl, src, now_ms() - sent);
            answered = 1;
            reached = icmp->type == ICMP_DEST_UNREACH;
        }
        if (!answered)
            printf("%d *\n", ttl);
        if (reached)
            return 0;
    }
    return 1;
}
