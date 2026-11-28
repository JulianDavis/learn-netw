/* arpscan IFACE
 *
 * Sweep the local IPv4 subnet of IFACE with ARP requests and print each
 * responder as "<ip> <mac>", one per line, sorted by IP ascending.
 *
 * Boilerplate (arg parsing, ioctls, the raw socket, printing) is done.
 * Implement the three TODO blocks: build the request, send one per host,
 * collect replies.
 *
 * Same-segment host discovery for networks you are authorised to probe.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/if_ether.h>   /* struct ether_arp, ARPOP_* */
#include <linux/if_packet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_HOSTS 4096

struct found {
    uint32_t ip;          /* network byte order */
    uint8_t  mac[6];
};

/* ----- interface facts, read via ioctl ---------------------------------- */
struct ifinfo {
    int      ifindex;
    uint32_t addr;        /* network byte order */
    uint32_t mask;        /* network byte order */
    uint8_t  mac[6];
};

static int get_ifinfo(int fd, const char *iface, struct ifinfo *out)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { perror("SIOCGIFINDEX"); return -1; }
    out->ifindex = ifr.ifr_ifindex;

    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) { perror("SIOCGIFADDR"); return -1; }
    out->addr = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;

    if (ioctl(fd, SIOCGIFNETMASK, &ifr) < 0) { perror("SIOCGIFNETMASK"); return -1; }
    out->mask = ((struct sockaddr_in *)&ifr.ifr_netmask)->sin_addr.s_addr;

    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { perror("SIOCGIFHWADDR"); return -1; }
    memcpy(out->mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

static int cmp_found(const void *a, const void *b)
{
    uint32_t x = ntohl(((const struct found *)a)->ip);
    uint32_t y = ntohl(((const struct found *)b)->ip);
    return (x > y) - (x < y);
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s IFACE\n", argv[0]); return 2; }
    const char *iface = argv[1];

    /* AF_PACKET socket bound to ARP only: the kernel filters IP for us. */
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) { perror("socket"); return 1; }

    struct ifinfo nic;
    if (get_ifinfo(fd, iface, &nic) < 0) return 1;

    struct sockaddr_ll ll;
    memset(&ll, 0, sizeof ll);
    ll.sll_family   = AF_PACKET;
    ll.sll_ifindex  = nic.ifindex;
    ll.sll_protocol = htons(ETH_P_ARP);
    ll.sll_halen    = 6;
    memset(ll.sll_addr, 0xff, 6);   /* broadcast */

    struct found hits[MAX_HOSTS];
    int nhits = 0;

    /* ---- TODO 1: build a template request frame --------------------------
     * Lay out, in a buffer:
     *   - 14-byte Ethernet header: dst ff:ff:ff:ff:ff:ff, src nic.mac,
     *     ether_type = htons(ETH_P_ARP)
     *   - struct ether_arp: arp_hrd=htons(ARPHRD_ETHER), arp_pro=htons(ETH_P_IP),
     *     arp_hln=6, arp_pln=4, arp_op=htons(ARPOP_REQUEST),
     *     arp_sha=nic.mac, arp_spa=nic.addr, arp_tha=0,
     *     arp_tpa set per target in the loop below.
     * ---------------------------------------------------------------------- */

    /* ---- TODO 2: send one request for every host address in the subnet ---
     * network   = nic.addr & nic.mask
     * broadcast = network | ~nic.mask
     * For each addr from network+1 .. broadcast-1 (host byte order loop,
     * convert with htonl), skipping nic.addr: set arp_tpa, then
     * sendto(fd, frame, framelen, 0, (struct sockaddr*)&ll, sizeof ll).
     * ---------------------------------------------------------------------- */

    /* ---- TODO 3: collect replies for ~1 second ---------------------------
     * Loop with poll(fd, POLLIN, timeout). On each readable, recv() a frame,
     * check it is an ARP reply (arp_op == htons(ARPOP_REPLY)), then record
     * arp_spa and arp_sha into hits[] (guard against duplicates and overflow).
     * Reset the deadline so the loop ends after ~1s of no new replies.
     * ---------------------------------------------------------------------- */

    (void)cmp_found;
    fprintf(stderr, "arpscan: not implemented\n");
    return 1;   /* replace with the printing below once implemented */

    /* qsort(hits, nhits, sizeof hits[0], cmp_found);
     * for (int i = 0; i < nhits; i++) {
     *     char ip[INET_ADDRSTRLEN];
     *     inet_ntop(AF_INET, &hits[i].ip, ip, sizeof ip);
     *     printf("%s %02x:%02x:%02x:%02x:%02x:%02x\n", ip,
     *            hits[i].mac[0], hits[i].mac[1], hits[i].mac[2],
     *            hits[i].mac[3], hits[i].mac[4], hits[i].mac[5]);
     * }
     * return 0; */
    (void)hits; (void)nhits;
}
