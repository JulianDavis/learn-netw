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
 *
 * main() and the checksum are done. Implement the two TODO functions.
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

/* The Internet checksum of len bytes. Over data that already contains a
 * correct checksum the result is 0. */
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

/* TODO 1: create the interface `name` and return the descriptor that is its
 * other end; -1 after printing a message if anything fails.
 *
 *   - open("/dev/net/tun", O_RDWR). This one device node serves every TUN
 *     and TAP interface; the descriptor is not an interface yet.
 *   - ioctl(fd, TUNSETIFF, &ifr) with a zeroed struct ifreq whose ifr_name
 *     is the name and whose ifr_flags is IFF_TUN | IFF_NO_PI.
 */
static int tun_open(const char *name)
{
    (void)name;
    fprintf(stderr, "tun_open: not implemented\n");
    return -1;
}

/* TODO 2: pkt holds len bytes: one packet the kernel transmitted on the
 * interface, starting with its IP header. If it is an ICMP echo request,
 * answer it.
 *
 *   - Ignore (just return) anything that is not IPv4, not ICMP, a fragment,
 *     not type 8 code 0, or whose ICMP checksum is wrong. Check the header
 *     length and the total length field against len before relying on them;
 *     the packet may be shorter or longer than its header claims.
 *   - The reply is the same packet with: source and destination address
 *     swapped, TTL 64, the IP header checksum recomputed; ICMP type 0 and the
 *     ICMP checksum recomputed (over the ICMP header and data). Identifier,
 *     sequence number and data stay as they are.
 *   - write() it to fd: the kernel receives on the interface what you write.
 *   - Print the line described above.
 */
static void handle(int fd, uint8_t *pkt, size_t len)
{
    (void)fd; (void)pkt; (void)len; (void)csum;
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
            perror("read");
            return 1;
        }
        handle(fd, buf, (size_t)n);
    }
}
