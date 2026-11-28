/*
 * sendframe - transmit one raw Ethernet frame (lab 1.1, reference solution).
 *
 *   sendframe IFACE DST_MAC ETHERTYPE_HEX PAYLOAD_STRING
 */
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int parse_mac(const char *s, unsigned char mac[ETH_ALEN])
{
    unsigned int b[ETH_ALEN];
    char extra;

    if (sscanf(s, "%x:%x:%x:%x:%x:%x%c", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &extra) != ETH_ALEN)
        return -1;
    for (int i = 0; i < ETH_ALEN; i++) {
        if (b[i] > 0xff)
            return -1;
        mac[i] = (unsigned char)b[i];
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s IFACE DST_MAC ETHERTYPE_HEX PAYLOAD_STRING\n", argv[0]);
        return 2;
    }

    const char *ifname = argv[1];
    unsigned char dst[ETH_ALEN];
    if (parse_mac(argv[2], dst) < 0) {
        fprintf(stderr, "bad MAC address: %s\n", argv[2]);
        return 2;
    }
    char *end;
    unsigned long ethertype = strtoul(argv[3], &end, 16);
    if (*end || ethertype > 0xffff) {
        fprintf(stderr, "bad EtherType: %s\n", argv[3]);
        return 2;
    }
    const char *payload = argv[4];
    size_t payload_len = strlen(payload);
    if (payload_len > ETH_DATA_LEN) {
        fprintf(stderr, "payload longer than %d bytes\n", ETH_DATA_LEN);
        return 2;
    }

    /* Protocol 0: this socket is never handed a received frame. We only send. */
    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        perror("socket(AF_PACKET)");
        return 1;
    }

    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        perror(ifname);
        return 1;
    }

    /* The kernel does not fill in the source MAC on a SOCK_RAW packet socket. */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        perror("SIOCGIFHWADDR");
        return 1;
    }

    unsigned char frame[ETH_FRAME_LEN];
    struct ethhdr *eh = (struct ethhdr *)frame;
    memcpy(eh->h_dest, dst, ETH_ALEN);
    memcpy(eh->h_source, ifr.ifr_hwaddr.sa_data, ETH_ALEN);
    eh->h_proto = htons((unsigned short)ethertype);
    memcpy(frame + ETH_HLEN, payload, payload_len);
    size_t frame_len = ETH_HLEN + payload_len;

    /* For SOCK_RAW only sll_ifindex decides where the frame goes; the
     * destination is whatever is in the frame itself. */
    struct sockaddr_ll addr;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family = AF_PACKET;
    addr.sll_ifindex = (int)ifindex;
    addr.sll_halen = ETH_ALEN;
    memcpy(addr.sll_addr, dst, ETH_ALEN);

    ssize_t n = sendto(fd, frame, frame_len, 0, (struct sockaddr *)&addr, sizeof(addr));
    if (n < 0) {
        perror("sendto");
        return 1;
    }
    if ((size_t)n != frame_len) {
        fprintf(stderr, "short send: %zd of %zu bytes\n", n, frame_len);
        return 1;
    }

    close(fd);
    return 0;
}
