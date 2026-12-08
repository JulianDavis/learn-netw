/* minivxlan IFNAME VNI LOCAL REMOTE
 *
 * One end of a point-to-point VXLAN tunnel, in user space. Reference
 * solution for lab 11.4.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/if_tun.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define VXLAN_PORT 4789
#define VXLAN_HLEN 8
#define VXLAN_F_VNI 0x08        /* the I flag: "the VNI field is valid" */
#define ETH_HLEN 14

static int tap_open(const char *name)
{
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);

    if (fd < 0) {
        perror("/dev/net/tun");
        return -1;
    }
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("TUNSETIFF");
        close(fd);
        return -1;
    }
    return fd;
}

static int udp_open(struct in_addr local)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(VXLAN_PORT), .sin_addr = local };
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    return fd;
}

/* The header in front of `frame`: flags, 24 reserved bits, VNI, 8 reserved bits. */
static size_t encap(uint8_t *out, uint32_t vni, const uint8_t *frame, size_t len)
{
    out[0] = VXLAN_F_VNI;
    out[1] = out[2] = out[3] = 0;
    out[4] = vni >> 16;
    out[5] = vni >> 8;
    out[6] = vni;
    out[7] = 0;
    memcpy(out + VXLAN_HLEN, frame, len);
    return VXLAN_HLEN + len;
}

/* Returns the offset of the inner frame, or -1 if the datagram is not ours. */
static int decap(const uint8_t *dgram, size_t len, uint32_t vni)
{
    if (len < VXLAN_HLEN + ETH_HLEN)
        return -1;
    if (!(dgram[0] & VXLAN_F_VNI))
        return -1;
    if (((uint32_t)dgram[4] << 16 | dgram[5] << 8 | dgram[6]) != vni)
        return -1;
    return VXLAN_HLEN;
}

static int run(int tap, int sock, uint32_t vni, struct in_addr remote)
{
    static uint8_t in[65536], out[65536 + VXLAN_HLEN];
    struct sockaddr_in peer = { .sin_family = AF_INET, .sin_port = htons(VXLAN_PORT), .sin_addr = remote };
    struct pollfd fds[2] = { { .fd = tap, .events = POLLIN }, { .fd = sock, .events = POLLIN } };

    for (;;) {
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            return 1;
        }
        if (fds[0].revents & POLLIN) {              /* the kernel transmitted a frame on the TAP */
            ssize_t n = read(tap, in, sizeof(in));

            if (n >= ETH_HLEN) {
                size_t len = encap(out, vni, in, (size_t)n);

                sendto(sock, out, len, 0, (struct sockaddr *)&peer, sizeof(peer));
            }
        }
        if (fds[1].revents & POLLIN) {              /* a datagram arrived on port 4789 */
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(sock, in, sizeof(in), 0, (struct sockaddr *)&from, &flen);
            int off;

            if (n < 0)
                continue;
            if (from.sin_addr.s_addr != remote.s_addr)
                continue;                           /* only our one peer may put frames on this LAN */
            off = decap(in, (size_t)n, vni);
            if (off < 0)
                continue;
            if (write(tap, in + off, (size_t)n - off) < 0)
                perror("write tap");
        }
        if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP | POLLNVAL))
            return 1;
    }
}

int main(int argc, char **argv)
{
    struct in_addr local, remote;
    unsigned long vni;
    int tap, sock;

    if (argc != 5 || inet_pton(AF_INET, argv[3], &local) != 1 || inet_pton(AF_INET, argv[4], &remote) != 1) {
        fprintf(stderr, "usage: %s IFNAME VNI LOCAL REMOTE\n", argv[0]);
        return 2;
    }
    vni = strtoul(argv[2], NULL, 0);
    if (vni >= 1UL << 24) {
        fprintf(stderr, "VNI must be below 2^24\n");
        return 2;
    }
    tap = tap_open(argv[1]);
    sock = udp_open(local);
    if (tap < 0 || sock < 0)
        return 1;
    return run(tap, sock, (uint32_t)vni, remote);
}
