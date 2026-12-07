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

static uint8_t my_mac[6], my_ip[4];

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

static int tap_open(const char *name)
{
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);

    if (fd < 0) {
        perror("/dev/net/tun");
        return -1;
    }
    memset(&ifr, 0, sizeof(ifr));
    /* IFF_TAP: layer 2, each read() is one Ethernet frame (no FCS). */
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("TUNSETIFF");
        close(fd);
        return -1;
    }
    return fd;
}

/* f is a whole frame: 14 bytes of Ethernet header, then a 28-byte ARP packet. */
static void handle_arp(int fd, uint8_t *f, size_t len)
{
    char tell[INET_ADDRSTRLEN], who[INET_ADDRSTRLEN];
    uint8_t *a = f + 14;

    if (len < 14 + 28)
        return;
    /* Ethernet (1) / IPv4 (0x0800), address lengths 6 and 4, a request (1). */
    if (memcmp(a, "\x00\x01\x08\x00\x06\x04\x00\x01", 8) || memcmp(a + 24, my_ip, 4))
        return;
    inet_ntop(AF_INET, a + 14, tell, sizeof(tell));
    inet_ntop(AF_INET, a + 24, who, sizeof(who));

    /* The reply goes to the asker: its addresses become the target fields,
     * ours the sender fields. */
    memcpy(f, a + 8, 6);            /* Ethernet destination: the asker's MAC */
    memcpy(f + 6, my_mac, 6);
    a[7] = 2;                       /* opcode: reply */
    memcpy(a + 18, a + 8, 6);       /* target hardware address */
    memcpy(a + 24, a + 14, 4);      /* target protocol address */
    memcpy(a + 8, my_mac, 6);       /* sender hardware address */
    memcpy(a + 14, my_ip, 4);       /* sender protocol address */
    if (write(fd, f, 14 + 28) < 0)
        perror("write");
    printf("arp who-has %s tell %s\n", who, tell);
}

static void handle_ip(int fd, uint8_t *f, size_t len)
{
    char src[INET_ADDRSTRLEN];
    uint8_t *ip = f + 14, *icmp;
    size_t ihl, total, ilen;
    uint16_t sum;

    /* A real network card only passes frames addressed to it. */
    if (len < 14 + 20 || memcmp(f, my_mac, 6) || ip[0] >> 4 != 4)
        return;
    ihl = (ip[0] & 0x0f) * 4;
    total = ip[2] << 8 | ip[3];
    if (ihl < 20 || 14 + total > len || total < ihl + 8)
        return;
    if (ip[9] != IPPROTO_ICMP || memcmp(ip + 16, my_ip, 4) || ((ip[6] << 8 | ip[7]) & 0x3fff))
        return;
    icmp = ip + ihl;
    ilen = total - ihl;
    if (icmp[0] != 8 || icmp[1] != 0 || csum(icmp, ilen) != 0)
        return;
    inet_ntop(AF_INET, ip + 12, src, sizeof(src));

    memcpy(f, f + 6, 6);            /* back to the station that sent it */
    memcpy(f + 6, my_mac, 6);
    memcpy(ip + 16, ip + 12, 4);
    memcpy(ip + 12, my_ip, 4);
    ip[8] = 64;
    ip[10] = ip[11] = 0;
    sum = csum(ip, ihl);
    ip[10] = sum >> 8;
    ip[11] = sum & 0xff;
    icmp[0] = 0;
    icmp[2] = icmp[3] = 0;
    sum = csum(icmp, ilen);
    icmp[2] = sum >> 8;
    icmp[3] = sum & 0xff;
    if (write(fd, f, 14 + total) < 0)
        perror("write");
    printf("echo %s seq %u\n", src, icmp[6] << 8 | icmp[7]);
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
