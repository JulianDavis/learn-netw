/* minitrace DST [MAX_TTL]
 *
 * Classic UDP traceroute, one probe per hop. For ttl = 1, 2, ... send a UDP
 * datagram to DST, port 33434 + ttl, with that TTL, and wait up to a second
 * for the ICMP error it provokes. One line per TTL on stdout, exactly:
 *
 *   1 10.4.3.1 0.052 ms        time exceeded from a router on the path
 *   2 *                        nothing came back for this TTL
 *   4 10.4.33.2 0.101 ms       destination unreachable: the probe arrived
 *
 * The address is the source of the ICMP error. Stop after the hop that
 * answered "destination unreachable". Exit status 0 if the destination was
 * reached, 1 if MAX_TTL (default 30) ran out first.
 *
 * Argument parsing, both sockets and the timing helper are done. Implement
 * the two TODO blocks.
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
     * each ICMP error carries it, which is how you recognise your own probes. */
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
        /* ---- TODO 1: send one probe with this TTL -------------------------
         * setsockopt(udp, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl)
         * dst.sin_port = htons(BASE_PORT + ttl)
         * note the time with now_ms(), then sendto(udp, <any few bytes>, ...).
         * ------------------------------------------------------------------ */

        /* ---- TODO 2: wait up to TIMEOUT_MS for the matching ICMP error ----
         * Loop: poll(raw) for the time that is left, then recvfrom(raw).
         * Walk the buffer, checking the length at every step:
         *
         *   struct iphdr      outer header; ihl * 4 bytes long
         *   struct icmphdr    type must be ICMP_TIME_EXCEEDED or ICMP_DEST_UNREACH
         *   struct iphdr      the quoted header of the packet that caused the
         *                     error: protocol must be IPPROTO_UDP and daddr
         *                     must be dst.sin_addr.s_addr; ihl * 4 bytes long
         *   struct udphdr     the quoted UDP header: source must be sport and
         *                     dest must be the port of this probe
         *
         * Anything that does not match is somebody else's ICMP: ignore it and
         * keep waiting. On a match print "<ttl> <source of the error> <ms> ms";
         * if it was ICMP_DEST_UNREACH, the probe reached DST: return 0.
         * If the time runs out, print "<ttl> *".
         * ------------------------------------------------------------------ */
        (void)sport; (void)dst; (void)now_ms;
        fprintf(stderr, "minitrace: not implemented\n");
        return 1;
    }
    return 1;
}
