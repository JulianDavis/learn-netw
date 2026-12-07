/* miniping DST [COUNT]
 *
 * Send COUNT (default 3) ICMP echo requests to DST over a raw socket, one at
 * a time, and report what comes back for each. Exactly these three line
 * formats, on stdout, one line per request:
 *
 *   64 bytes from 10.4.20.2: icmp_seq=1 ttl=63 time=0.071 ms
 *   From 10.4.2.1 icmp_seq=1 Destination unreachable (code 0)
 *   icmp_seq=1 timeout
 *
 * "64" is the length of the ICMP message (8-byte header + 56 bytes of
 * payload), ttl is the TTL of the IP packet that carried the reply, and
 * "From" names the router or host that sent the error.
 *
 * Exit status 0 if at least one echo reply arrived, 1 otherwise.
 *
 * Argument parsing, the socket and the timing helper are done. Implement the
 * three TODO blocks.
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

/* ---- TODO 1: the Internet checksum (RFC 1071) ----------------------------
 * Sum the data as 16-bit words into a 32-bit accumulator. If the length is
 * odd, the last byte is the high-order half of a word whose other half is 0.
 * Fold the carries (the bits above 16) back into the low 16 bits until none
 * are left, and return the one's complement of the result.
 *
 * Read the words in memory order (memcpy into a uint16_t) and the result can
 * be stored into the header as it is, with no htons().
 * -------------------------------------------------------------------------- */
static uint16_t in_cksum(const void *data, size_t len)
{
    (void)data; (void)len;
    return 0;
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

    /* A raw ICMP socket: you write the ICMP message, the kernel prepends the IP
     * header. On receive you get every ICMP packet the host receives, IP
     * header included. */
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) { perror("socket"); return 1; }

    setvbuf(stdout, NULL, _IOLBF, 0);
    uint16_t id = htons(getpid() & 0xffff);   /* identifies this process's requests */
    int replies = 0;

    for (int seq = 1; seq <= count; seq++) {
        /* ---- TODO 2: build and send one echo request ----------------------
         * In a buffer of sizeof(struct icmphdr) + PAYLOAD bytes:
         *   type = ICMP_ECHO, code = 0,
         *   un.echo.id = id, un.echo.sequence = htons(seq),
         *   PAYLOAD bytes of anything after the header,
         *   checksum = in_cksum() over the whole message, computed with the
         *   checksum field set to 0.
         * Note the time with now_ms(), then sendto(fd, ..., &dst).
         * ------------------------------------------------------------------ */

        /* ---- TODO 3: wait up to TIMEOUT_MS for the answer -----------------
         * Loop: poll(fd) for the time that is left, then recvfrom().
         * The buffer starts with the IP header (struct iphdr); the ICMP
         * message begins ihl * 4 bytes in.
         *
         *   ICMP_ECHOREPLY whose id and sequence are ours:
         *       print the "bytes from" line, replies++, stop waiting.
         *   ICMP_DEST_UNREACH: after the 8-byte ICMP header comes a copy of
         *       the IP header of the packet that caused the error, then the
         *       first 8 bytes of its payload (our echo header). If that inner
         *       packet is ICMP_ECHO with our id and sequence:
         *       print the "From" line with icmp->code, stop waiting.
         *   anything else (other processes' replies, errors about other
         *       packets, truncated data): ignore it and keep waiting.
         *
         * If the time runs out, print the "timeout" line.
         * ------------------------------------------------------------------ */
        (void)seq; (void)id; (void)dst; (void)now_ms; (void)in_cksum;
        fprintf(stderr, "miniping: not implemented\n");
        return 1;
    }
    close(fd);
    return replies ? 0 : 1;
}
