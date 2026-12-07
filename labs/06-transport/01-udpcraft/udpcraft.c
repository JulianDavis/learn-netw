/* udpcraft SRC_IP SRC_PORT DST_IP DST_PORT MESSAGE
 *
 * Build one UDP datagram by hand, IP header included, send it on a raw
 * socket, and report what comes back within a second. One line on stdout:
 *
 *   reply from 10.6.10.2:7: hello        a UDP datagram came back from
 *                                        DST_IP:DST_PORT to SRC_IP:SRC_PORT
 *   port unreachable from 10.6.10.2      an ICMP port unreachable (3/3) quoting
 *                                        our datagram came back
 *   no reply                             neither
 *
 * Exit status 0 after a reply, 1 otherwise.
 *
 * The source address is whatever the command line says. Nothing checks that
 * it is yours.
 *
 * main(), the sockets and the checksum arithmetic are done. Implement the
 * three TODO functions.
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

/* ---- TODO 1: the UDP checksum ---------------------------------------------
 * It covers a 12-byte pseudo-header that is never transmitted, then the UDP
 * header (with its checksum field as 0) and the data:
 *
 *     source address (4) | destination address (4) | zero (1) | protocol (1) |
 *     UDP length (2, network order: the same value as in the UDP header)
 *
 * Feed all of it through sum16() and fold(). If the result is 0, send 0xffff
 * instead: a checksum field of 0 tells the receiver that there is none.
 *
 * saddr and daddr are in network byte order, as they go into the packet.
 * `udp` points at the UDP header, `len` is header plus data.
 * -------------------------------------------------------------------------- */
static uint16_t udp_checksum(uint32_t saddr, uint32_t daddr, const void *udp, size_t len)
{
    (void)saddr; (void)daddr; (void)udp; (void)len; (void)sum16; (void)fold;
    return 0;
}

/* ---- TODO 2: build the packet ----------------------------------------------
 * In buf: a struct iphdr, a struct udphdr, then the message (without its
 * terminating NUL). Return the total length.
 *
 * IP header: version 4, ihl 5, tot_len, frag_off = htons(IP_DF), ttl 64,
 * protocol IPPROTO_UDP, saddr, daddr. Leave id and check at 0: with
 * IP_HDRINCL the kernel fills in the identification when it is 0, and always
 * computes the header checksum (and overwrites tot_len).
 *
 * UDP header: source and dest ports and len in network order, then check =
 * udp_checksum() computed last, over the finished header and data.
 * -------------------------------------------------------------------------- */
static size_t build(uint8_t *buf, uint32_t saddr, uint16_t sport,
                    uint32_t daddr, uint16_t dport, const char *msg)
{
    (void)buf; (void)saddr; (void)sport; (void)daddr; (void)dport; (void)msg; (void)udp_checksum;
    return 0;
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* ---- TODO 3: wait up to TIMEOUT_MS for the answer --------------------------
 * poll() both sockets until the deadline. Everything they deliver starts with
 * an IP header; the payload begins ihl * 4 bytes in.
 *
 * ufd (raw, IPPROTO_UDP) receives a copy of every UDP datagram that reaches
 *   this host. Ours is the one from daddr:dport to saddr:sport. Print the
 *   "reply from" line with its data and return 0.
 * ifd (raw, IPPROTO_ICMP) receives every ICMP packet. Ours is type
 *   ICMP_DEST_UNREACH, code ICMP_PORT_UNREACH, quoting an IP header with
 *   protocol UDP, saddr -> daddr, followed by a UDP header with our ports.
 *   Print the "port unreachable from" line (the sender of the ICMP packet)
 *   and return 1.
 * Skip anything else, and anything too short to contain what you are about
 * to read. When the time is up, print "no reply" and return 1.
 * -------------------------------------------------------------------------- */
static int wait_reply(int ufd, int ifd, uint32_t saddr, uint16_t sport,
                      uint32_t daddr, uint16_t dport)
{
    (void)ufd; (void)ifd; (void)saddr; (void)sport; (void)daddr; (void)dport; (void)now_ms;
    fprintf(stderr, "udpcraft: wait_reply: not implemented\n");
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

    /* A raw socket for protocol 17 with IP_HDRINCL: we supply the packet from
     * the IP header on. The same socket receives every incoming UDP datagram.
     * A second raw socket listens for ICMP errors. */
    int ufd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    int ifd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (ufd < 0 || ifd < 0) { perror("socket"); return 1; }
    if (setsockopt(ufd, IPPROTO_IP, IP_HDRINCL, &one, sizeof one) < 0) { perror("IP_HDRINCL"); return 1; }

    size_t len = build(pkt, src.s_addr, sport, dst.s_addr, dport, argv[5]);
    if (len == 0) { fprintf(stderr, "udpcraft: build: not implemented\n"); return 1; }
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_addr = dst };
    if (sendto(ufd, pkt, len, 0, (struct sockaddr *)&to, sizeof to) < 0) { perror("sendto"); return 1; }

    return wait_reply(ufd, ifd, src.s_addr, sport, dst.s_addr, dport);
}
