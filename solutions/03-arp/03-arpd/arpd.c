/* arpd IFACE IP -- reference solution.
 * Answer ARP requests for IP on IFACE with IFACE's own MAC until killed. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <linux/if_packet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 3) { fprintf(stderr, "usage: %s IFACE IP\n", argv[0]); return 2; }

    uint32_t our_ip;
    if (inet_pton(AF_INET, argv[2], &our_ip) != 1) {
        fprintf(stderr, "bad IP: %s\n", argv[2]); return 2;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) { perror("socket"); return 1; }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { perror("SIOCGIFINDEX"); return 1; }
    int ifindex = ifr.ifr_ifindex;
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { perror("SIOCGIFHWADDR"); return 1; }
    uint8_t our_mac[6];
    memcpy(our_mac, ifr.ifr_hwaddr.sa_data, 6);

    struct sockaddr_ll ll;
    memset(&ll, 0, sizeof ll);
    ll.sll_family  = AF_PACKET;
    ll.sll_ifindex = ifindex;
    ll.sll_halen   = 6;

    setvbuf(stderr, NULL, _IOLBF, 0);
    fprintf(stderr, "arpd: answering ARP for %s with %02x:%02x:%02x:%02x:%02x:%02x\n",
            argv[2], our_mac[0], our_mac[1], our_mac[2],
            our_mac[3], our_mac[4], our_mac[5]);

    for (;;) {
        uint8_t buf[1500];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < (ssize_t)(sizeof(struct ether_header) + sizeof(struct ether_arp)))
            continue;
        struct ether_header *eth = (void *)buf;
        struct ether_arp *arp = (void *)(buf + sizeof *eth);

        if (arp->arp_op != htons(ARPOP_REQUEST)) continue;
        if (memcmp(arp->arp_tpa, &our_ip, 4) != 0) continue;

        uint8_t requester_mac[6];
        memcpy(requester_mac, arp->arp_sha, 6);
        uint8_t requester_ip[4];
        memcpy(requester_ip, arp->arp_spa, 4);

        /* Ethernet: reply straight back to the requester. */
        memcpy(eth->ether_dhost, requester_mac, 6);
        memcpy(eth->ether_shost, our_mac, 6);

        /* ARP reply: we are our_ip at our_mac; target is the requester. */
        arp->arp_op = htons(ARPOP_REPLY);
        memcpy(arp->arp_tha, requester_mac, 6);
        memcpy(arp->arp_tpa, requester_ip, 4);
        memcpy(arp->arp_sha, our_mac, 6);
        memcpy(arp->arp_spa, &our_ip, 4);

        ll.sll_protocol = htons(ETH_P_ARP);
        memcpy(ll.sll_addr, requester_mac, 6);
        if (sendto(fd, buf, sizeof *eth + sizeof *arp, 0,
                   (struct sockaddr *)&ll, sizeof ll) < 0)
            perror("sendto");
    }
}
