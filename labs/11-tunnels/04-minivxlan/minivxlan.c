/* minivxlan IFNAME VNI LOCAL REMOTE
 *
 * One end of a point-to-point VXLAN tunnel, in user space. The other end is
 * the kernel's own VXLAN device, so every byte has to be right.
 *
 *   - creates the TAP device IFNAME (lab 10.2);
 *   - binds a UDP socket to LOCAL, port 4789;
 *   - every frame the kernel transmits on the TAP is sent to REMOTE:4789
 *     behind an 8-byte VXLAN header carrying VNI;
 *   - every datagram that arrives from REMOTE with a valid header and this
 *     VNI is unwrapped and written to the TAP.
 *
 * The VXLAN header (RFC 7348):
 *
 *    0                   1                   2                   3
 *    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *   |R|R|R|R|I|R|R|R|            Reserved                           |
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *   |                VXLAN Network Identifier (VNI) |   Reserved    |
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * I must be 1, reserved bits are sent as 0. The inner Ethernet frame follows
 * directly, without preamble or frame check sequence.
 *
 * Whoever runs the program gives the TAP an address and brings it up:
 *
 *   ip addr add 10.11.40.1/24 dev tap0
 *   ip link set tap0 up
 *
 * Prints nothing in normal operation. Runs until killed.
 *
 * tap_open() and main() are done. Implement the four TODO functions.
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

/* TODO 1: a UDP socket bound to `local`, port VXLAN_PORT. Return the
 * descriptor, or -1 after printing a message. */
static int udp_open(struct in_addr local)
{
    (void)local;
    fprintf(stderr, "udp_open: not implemented\n");
    return -1;
}

/* TODO 2: write the VXLAN header for `vni` to out, followed by the len bytes
 * of `frame`. Return the total length. out is large enough. */
static size_t encap(uint8_t *out, uint32_t vni, const uint8_t *frame, size_t len)
{
    (void)out; (void)vni; (void)frame; (void)len;
    return 0;
}

/* TODO 3: dgram is the payload of a UDP datagram, len bytes. Return the offset
 * at which the inner frame starts, or -1 if this is not a frame for us:
 *
 *   - too short to hold a VXLAN header and an Ethernet header;
 *   - the I flag is not set;
 *   - the VNI is not `vni`.
 */
static int decap(const uint8_t *dgram, size_t len, uint32_t vni)
{
    (void)dgram; (void)len; (void)vni;
    return -1;
}

/* TODO 4: the forwarding loop. Wait for either descriptor to become readable
 * (poll() on both), then:
 *
 *   - tap readable: read() one frame, encap() it, sendto() REMOTE, port
 *     VXLAN_PORT.
 *   - sock readable: recvfrom() one datagram. Drop it unless it comes from
 *     REMOTE's address (any source port: the kernel's VXLAN device picks its
 *     source port per flow). decap() it and write() the inner frame to the
 *     tap.
 *
 * One read() is one frame; one recvfrom() is one datagram. Never stop because
 * a single packet was bad. Return 1 on an error that makes going on
 * pointless.
 */
static int run(int tap, int sock, uint32_t vni, struct in_addr remote)
{
    (void)tap; (void)sock; (void)vni; (void)remote; (void)encap; (void)decap;
    fprintf(stderr, "run: not implemented\n");
    return 1;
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
