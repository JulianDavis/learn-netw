/* udpcraft SRC_IP SRC_PORT DST_IP DST_PORT MESSAGE  -- reference solution */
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

#define TIMEOUT_MS 1000

/* Add `len` bytes to a running one's-complement sum, as 16-bit words in
 * memory order. An odd last byte is the first half of a word padded with 0. */
static uint32_t sum16(const void *data, size_t len, uint32_t sum)
{
    const uint8_t *p = data;
    uint16_t w;

    for (; len > 1; len -= 2, p += 2) {
        memcpy(&w, p, 2);
        sum += w;
    }
    if (len) {
        w = 0;
        memcpy(&w, p, 1);
        sum += w;
    }
    return sum;
}

/* Fold the carries back in and complement: the finished checksum. */
static uint16_t fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t udp_checksum(uint32_t saddr, uint32_t daddr, const void *udp, size_t len)
{
    struct {
        uint32_t saddr, daddr;
        uint8_t zero, proto;
        uint16_t len;
    } pseudo = { saddr, daddr, 0, IPPROTO_UDP, htons(len) };
    uint16_t c = fold(sum16(udp, len, sum16(&pseudo, sizeof pseudo, 0)));

    return c ? c : 0xffff;      /* 0 on the wire means "no checksum" */
}

static size_t build(uint8_t *buf, uint32_t saddr, uint16_t sport,
                    uint32_t daddr, uint16_t dport, const char *msg)
{
    size_t mlen = strlen(msg);
    struct iphdr *ip = (struct iphdr *)buf;
    struct udphdr *udp = (struct udphdr *)(buf + sizeof *ip);

    memset(buf, 0, sizeof *ip + sizeof *udp);
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons(sizeof *ip + sizeof *udp + mlen);
    ip->frag_off = htons(IP_DF);
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->saddr = saddr;
    ip->daddr = daddr;
    /* ip->id and ip->check stay 0: the kernel fills them in. */

    udp->source = htons(sport);
    udp->dest = htons(dport);
    udp->len = htons(sizeof *udp + mlen);
    memcpy(udp + 1, msg, mlen);
    udp->check = udp_checksum(saddr, daddr, udp, sizeof *udp + mlen);
    return sizeof *ip + sizeof *udp + mlen;
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* Returns 0 after printing a reply line, 1 otherwise. */
static int wait_reply(int ufd, int ifd, uint32_t saddr, uint16_t sport,
                      uint32_t daddr, uint16_t dport)
{
    double deadline = now_ms() + TIMEOUT_MS;
    uint8_t buf[2048];
    char a[INET_ADDRSTRLEN];

    for (;;) {
        double left = deadline - now_ms();
        struct pollfd pfd[2] = { { ufd, POLLIN, 0 }, { ifd, POLLIN, 0 } };

        if (left <= 0 || poll(pfd, 2, (int)left + 1) <= 0)
            break;

        if (pfd[0].revents & POLLIN) {
            ssize_t n = recv(ufd, buf, sizeof buf, 0);
            struct iphdr *ip = (struct iphdr *)buf;
            size_t hl = n >= (ssize_t)sizeof *ip ? ip->ihl * 4u : 0;
            struct udphdr *udp = (struct udphdr *)(buf + hl);

            if (hl >= sizeof *ip && (size_t)n >= hl + sizeof *udp &&
                ip->saddr == daddr && ip->daddr == saddr &&
                udp->source == htons(dport) && udp->dest == htons(sport)) {
                size_t ulen = ntohs(udp->len);
                if (ulen >= sizeof *udp && hl + ulen <= (size_t)n) {
                    printf("reply from %s:%u: %.*s\n", inet_ntop(AF_INET, &ip->saddr, a, sizeof a),
                           dport, (int)(ulen - sizeof *udp), (char *)(udp + 1));
                    return 0;
                }
            }
        }
        if (pfd[1].revents & POLLIN) {
            ssize_t n = recv(ifd, buf, sizeof buf, 0);
            struct iphdr *ip = (struct iphdr *)buf;
            size_t hl = n >= (ssize_t)sizeof *ip ? ip->ihl * 4u : 0;
            struct icmphdr *icmp = (struct icmphdr *)(buf + hl);
            struct iphdr *qip = (struct iphdr *)(icmp + 1);

            if (hl < sizeof *ip || (size_t)n < hl + sizeof *icmp + sizeof *qip)
                continue;
            size_t qhl = qip->ihl * 4u;
            struct udphdr *qudp = (struct udphdr *)((uint8_t *)qip + qhl);

            if (qhl < sizeof *qip || (size_t)n < hl + sizeof *icmp + qhl + sizeof *qudp)
                continue;
            if (icmp->type == ICMP_DEST_UNREACH && icmp->code == ICMP_PORT_UNREACH &&
                qip->protocol == IPPROTO_UDP && qip->saddr == saddr && qip->daddr == daddr &&
                qudp->source == htons(sport) && qudp->dest == htons(dport)) {
                printf("port unreachable from %s\n", inet_ntop(AF_INET, &ip->saddr, a, sizeof a));
                return 1;
            }
        }
    }
    printf("no reply\n");
    return 1;
}

int main(int argc, char **argv)
{
    struct in_addr src, dst;
    uint8_t pkt[1500];
    int one = 1;

    if (argc != 6 || inet_pton(AF_INET, argv[1], &src) != 1 || inet_pton(AF_INET, argv[3], &dst) != 1 ||
        strlen(argv[5]) > 1400) {
        fprintf(stderr, "usage: %s SRC_IP SRC_PORT DST_IP DST_PORT MESSAGE\n", argv[0]);
        return 2;
    }
    uint16_t sport = atoi(argv[2]), dport = atoi(argv[4]);

    int ufd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    int ifd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (ufd < 0 || ifd < 0) { perror("socket"); return 1; }
    if (setsockopt(ufd, IPPROTO_IP, IP_HDRINCL, &one, sizeof one) < 0) { perror("IP_HDRINCL"); return 1; }

    size_t len = build(pkt, src.s_addr, sport, dst.s_addr, dport, argv[5]);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_addr = dst };
    if (sendto(ufd, pkt, len, 0, (struct sockaddr *)&to, sizeof to) < 0) { perror("sendto"); return 1; }

    return wait_reply(ufd, ifd, src.s_addr, sport, dst.s_addr, dport);
}
