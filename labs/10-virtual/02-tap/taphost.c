/* taphost IFNAME IP MAC
 *
 * A host that exists only in this program. It creates a TAP device called
 * IFNAME; whoever runs it plugs that device into a bridge:
 *
 *   ip link set tap0 master br0
 *   ip link set tap0 up
 *
 * From then on the program is a station on that switch with address IP and
 * Ethernet address MAC. It does the two things a host needs to be pinged:
 *
 *   - it answers ARP requests for IP with MAC;
 *   - it answers ICMP echo requests addressed to MAC and IP.
 *
 * One line for each:
 *
 *   arp who-has 10.10.2.99 tell 10.10.2.11
 *   echo 10.10.2.11 seq 1
 *
 * Everything else is ignored. Runs until killed.
 *
 * main() and the checksum are done. Implement the three TODO functions.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_tun.h>       /* TUNSETIFF, IFF_TAP, IFF_NO_PI */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint8_t my_mac[6], my_ip[4];     /* from the command line */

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

/* TODO 1: as tun_open() in lab 10.1, with IFF_TAP in place of IFF_TUN. */
static int tap_open(const char *name)
{
    (void)name;
    fprintf(stderr, "tap_open: not implemented\n");
    return -1;
}

/* TODO 2: f is a whole frame of len bytes whose EtherType is ARP (0x0806):
 * a 14-byte Ethernet header, then the ARP packet (lab 3.1):
 *
 *   offset 14  hardware type (1), protocol type (0x0800), lengths 6 and 4
 *          20  opcode: 1 request, 2 reply
 *          22  sender MAC (6)    28  sender IP (4)
 *          32  target MAC (6)    38  target IP (4)
 *
 * If it is a request for my_ip, write() the reply: an Ethernet frame from
 * my_mac to the asker, opcode 2, sender fields my_mac and my_ip, target
 * fields the asker's MAC and IP. Print the "arp who-has" line.
 */
static void handle_arp(int fd, uint8_t *f, size_t len)
{
    (void)fd; (void)f; (void)len;
}

/* TODO 3: f is a whole frame of len bytes whose EtherType is IPv4. If it is
 * addressed to my_mac and my_ip and is an ICMP echo request, write() the
 * reply (as in lab 10.1, plus the Ethernet header: from my_mac, to the MAC
 * the request came from) and print the "echo" line.
 *
 * Ignore frames for another destination MAC: the bridge floods frames whose
 * destination it has not learned, and a real network card would discard
 * those. Check lengths before using them.
 */
static void handle_ip(int fd, uint8_t *f, size_t len)
{
    (void)fd; (void)f; (void)len; (void)csum;
}

int main(int argc, char **argv)
{
    static uint8_t buf[65536];
    unsigned m[6];
    int fd;

    if (argc != 4 || inet_pton(AF_INET, argv[2], my_ip) != 1 ||
        sscanf(argv[3], "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) {
        fprintf(stderr, "usage: %s IFNAME IP MAC\n", argv[0]);
        return 2;
    }
    for (int i = 0; i < 6; i++)
        my_mac[i] = (uint8_t)m[i];
    setvbuf(stdout, NULL, _IOLBF, 0);
    fd = tap_open(argv[1]);
    if (fd < 0)
        return 1;

    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));     /* exactly one frame */
        unsigned ethertype;

        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("read");
            return 1;
        }
        if (n < 14)
            continue;
        ethertype = buf[12] << 8 | buf[13];
        if (ethertype == 0x0806)
            handle_arp(fd, buf, (size_t)n);
        else if (ethertype == 0x0800)
            handle_ip(fd, buf, (size_t)n);
    }
}
