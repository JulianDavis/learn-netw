/* arpd IFACE IP
 *
 * Answer every ARP request for IP, on IFACE, with IFACE's own MAC, until
 * killed. Requests for any other address are ignored.
 *
 * This is the primitive behind proxy ARP (answering for an address you can
 * reach) and, when the address is someone else's, ARP spoofing. Run it only on
 * networks you are authorised to test -- here, the isolated lab segment.
 *
 * Boilerplate (arg parsing, interface lookup, the raw socket, the receive
 * loop) is done. Implement the two TODO blocks: decide whether a received
 * frame is a request for our IP, and build + send the reply.
 */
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
    const char *iface = argv[1];

    uint32_t our_ip;                      /* network byte order */
    if (inet_pton(AF_INET, argv[2], &our_ip) != 1) {
        fprintf(stderr, "bad IP: %s\n", argv[2]); return 2;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) { perror("socket"); return 1; }

    /* interface index and MAC */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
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

    fprintf(stderr, "arpd: answering ARP for %s with %02x:%02x:%02x:%02x:%02x:%02x\n",
            argv[2], our_mac[0], our_mac[1], our_mac[2],
            our_mac[3], our_mac[4], our_mac[5]);

    (void)our_ip;
    fprintf(stderr, "arpd: not implemented\n");
    return 1;   /* remove once the loop below is implemented */

    for (;;) {
        uint8_t buf[1500];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < (ssize_t)(sizeof(struct ether_header) + sizeof(struct ether_arp)))
            continue;
        struct ether_header *eth = (void *)buf;
        struct ether_arp *arp = (void *)(buf + sizeof *eth);

        /* ---- TODO 1: is this a request for our IP? ----------------------
         * Skip unless arp->arp_op == htons(ARPOP_REQUEST) and the target
         * protocol address (arp->arp_tpa, 4 bytes) equals our_ip.
         * ----------------------------------------------------------------- */

        /* ---- TODO 2: build and send the reply ---------------------------
         * Reuse buf in place:
         *   Ethernet: dst = the requester's MAC (eth->ether_shost),
         *             src = our_mac, ether_type stays ETH_P_ARP.
         *   ARP: arp_op = htons(ARPOP_REPLY);
         *        target hw/proto = the requester's old sender hw/proto;
         *        sender hw = our_mac, sender proto = our_ip.
         * Then send unicast to the requester:
         *   ll.sll_protocol = htons(ETH_P_ARP);
         *   memcpy(ll.sll_addr, <requester MAC>, 6);
         *   sendto(fd, buf, sizeof *eth + sizeof *arp, 0,
         *          (struct sockaddr*)&ll, sizeof ll);
         * ----------------------------------------------------------------- */
        (void)eth; (void)arp;
    }
}
