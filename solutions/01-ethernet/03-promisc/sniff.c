/*
 * sniff - print one line per Ethernet frame, optionally in promiscuous mode
 * (lab 1.3, reference solution).
 *
 *   sniff [-p] IFACE
 *
 *   <pkttype> <src mac> > <dst mac> 0x<ethertype> len <bytes>
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SOL_PACKET
#define SOL_PACKET 263
#endif

static const char *fmt_mac(const unsigned char *mac, char *buf)
{
    sprintf(buf, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

static const char *pkttype_name(unsigned char t)
{
    switch (t) {
    case PACKET_HOST:      return "host";
    case PACKET_BROADCAST: return "broadcast";
    case PACKET_MULTICAST: return "multicast";
    case PACKET_OTHERHOST: return "otherhost";
    case PACKET_OUTGOING:  return "outgoing";
    default:               return "unknown";
    }
}

int main(int argc, char **argv)
{
    int promisc = 0;
    int argi = 1;

    if (argi < argc && strcmp(argv[argi], "-p") == 0) {
        promisc = 1;
        argi++;
    }
    if (argc - argi != 1) {
        fprintf(stderr, "usage: %s [-p] IFACE\n", argv[0]);
        return 2;
    }
    const char *ifname = argv[argi];

    setvbuf(stdout, NULL, _IOLBF, 0);

    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        perror(ifname);
        return 1;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        perror("socket(AF_PACKET)");
        return 1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind");
        return 1;
    }

    if (promisc) {
        /* Takes one reference on dev->promiscuity. The kernel releases it when
         * this socket closes, so a crash cannot leave the interface promiscuous. */
        struct packet_mreq mr;
        memset(&mr, 0, sizeof(mr));
        mr.mr_ifindex = (int)ifindex;
        mr.mr_type = PACKET_MR_PROMISC;
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) {
            perror("PACKET_ADD_MEMBERSHIP");
            return 1;
        }
    }

    static unsigned char buf[65536];
    for (;;) {
        struct sockaddr_ll from;
        socklen_t fromlen = sizeof(from);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("recvfrom");
            return 1;
        }
        if (n < ETH_HLEN)
            continue;

        const struct ethhdr *eh = (const struct ethhdr *)buf;
        char src[18], dst[18];
        printf("%s %s > %s 0x%04x len %zd\n", pkttype_name(from.sll_pkttype),
               fmt_mac(eh->h_source, src), fmt_mac(eh->h_dest, dst), ntohs(eh->h_proto), n);
    }
}
