/*
 * sendframe - transmit one raw Ethernet frame (lab 1.1).
 *
 *   sendframe IFACE DST_MAC ETHERTYPE_HEX PAYLOAD_STRING
 *   sendframe eth0 02:00:00:00:02:00 88b5 "hello"
 *
 * The frame's source address must be IFACE's own MAC. The payload is the
 * bytes of PAYLOAD_STRING, without the terminating NUL. Exit 0 on success.
 *
 * Needs CAP_NET_RAW: run it through `netlab sh h1 ...`.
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

/* "aa:bb:cc:dd:ee:ff" -> 6 bytes. Returns 0 on success. */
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

    /*
     * TODO 1: open a packet socket: AF_PACKET, SOCK_RAW.
     *         Which protocol argument suits a socket that only sends?
     *
     * TODO 2: find IFACE's interface index, and its MAC address
     *         (SIOCGIFHWADDR on the socket, with ifr_name set).
     *
     * TODO 3: build the frame in a buffer: struct ethhdr (h_dest, h_source,
     *         h_proto in network byte order) followed by the payload.
     *
     * TODO 4: fill a struct sockaddr_ll (sll_family, sll_ifindex, sll_halen,
     *         sll_addr) and sendto() the frame. Check that every byte went out.
     */
    (void)ifname;
    (void)dst;
    (void)ethertype;
    (void)payload;

    fprintf(stderr, "sendframe: not implemented\n");
    return 1;
}
