/* tunecho IFNAME
 *
 * Create a TUN device called IFNAME and answer every ICMP echo request that
 * the kernel routes into it. The program is the "network" behind the
 * interface: whatever address is pinged there, it replies as that address.
 *
 * It only creates the device. Bringing it up and routing something to it is
 * left to whoever runs it:
 *
 *   ip link set tun0 up
 *   ip route add 10.10.9.0/24 dev tun0
 *
 * One line per request answered:
 *
 *   echo 10.10.1.2 > 10.10.9.77 seq 1 len 56
 *
 * (len is the number of bytes after the 8-byte ICMP header.) Everything else
 * read from the device is ignored. Runs until killed; the device disappears
 * with the program.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_tun.h>       /* TUNSETIFF, IFF_TUN, IFF_NO_PI */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The Internet checksum of len bytes. */
static uint16_t csum(const uint8_t *p, size_t len)
{
    uint32_t sum = 0;

    for (; len > 1; p += 2, len -= 2)
        sum += p[0] << 8 | p[1];
    if (len)
        sum += p[0] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

/* Open the clone device and turn the descriptor into the interface `name`. */
static int tun_open(const char *name)
{
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);

    if (fd < 0) {
        perror("/dev/net/tun");
        return -1;
    }
    memset(&ifr, 0, sizeof(ifr));
    /* IFF_TUN: layer 3, each read() is one IP packet. IFF_NO_PI: without the
     * 4-byte "packet information" header (flags, EtherType) in front. */
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("TUNSETIFF");
        close(fd);
        return -1;
    }
    return fd;
}

/* One packet the kernel sent out of the interface. If it is an echo request,
 * turn it into the reply in place and write it back: what is written to the
 * descriptor is a packet the kernel receives on the interface. */
static void handle(int fd, uint8_t *pkt, size_t len)
{
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    uint8_t tmp[4], *icmp;
    size_t ihl, total, ilen;
    uint16_t sum;

    if (len < 20 || pkt[0] >> 4 != 4)
        return;
    ihl = (pkt[0] & 0x0f) * 4;
    total = pkt[2] << 8 | pkt[3];
    if (ihl < 20 || total > len || total < ihl + 8 || pkt[9] != IPPROTO_ICMP)
        return;
    if ((pkt[6] << 8 | pkt[7]) & 0x3fff)    /* a fragment */
        return;
    icmp = pkt + ihl;
    ilen = total - ihl;
    if (icmp[0] != 8 || icmp[1] != 0 || csum(icmp, ilen) != 0)
        return;

    inet_ntop(AF_INET, pkt + 12, src, sizeof(src));
    inet_ntop(AF_INET, pkt + 16, dst, sizeof(dst));

    /* IP: swap the addresses, start a fresh TTL, redo the header checksum. */
    memcpy(tmp, pkt + 12, 4);
    memcpy(pkt + 12, pkt + 16, 4);
    memcpy(pkt + 16, tmp, 4);
    pkt[8] = 64;
    pkt[10] = pkt[11] = 0;
    sum = csum(pkt, ihl);
    pkt[10] = sum >> 8;
    pkt[11] = sum & 0xff;

    /* ICMP: type 0, same id, sequence number and data. */
    icmp[0] = 0;
    icmp[2] = icmp[3] = 0;
    sum = csum(icmp, ilen);
    icmp[2] = sum >> 8;
    icmp[3] = sum & 0xff;

    if (write(fd, pkt, total) < 0)
        perror("write");
    printf("echo %s > %s seq %u len %zu\n", src, dst, icmp[6] << 8 | icmp[7], ilen - 8);
}

int main(int argc, char **argv)
{
    static uint8_t buf[65536];
    int fd;

    if (argc != 2) {
        fprintf(stderr, "usage: %s IFNAME\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    fd = tun_open(argv[1]);
    if (fd < 0)
        return 1;

    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));     /* exactly one packet */

        if (n < 0) {
            if (errno == EINTR)
                continue;
            /* EIO while the interface is down is not the case: read() simply
             * blocks until the kernel has a packet to transmit. */
            perror("read");
            return 1;
        }
        handle(fd, buf, (size_t)n);
    }
}
