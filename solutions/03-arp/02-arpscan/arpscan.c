/* arpscan IFACE  -- reference solution.
 * Sweep the local IPv4 subnet with ARP and print "<ip> <mac>" per responder. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <linux/if_packet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_HOSTS 4096

struct found { uint32_t ip; uint8_t mac[6]; };

struct ifinfo { int ifindex; uint32_t addr; uint32_t mask; uint8_t mac[6]; };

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

static long now_ms(void)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s IFACE\n", argv[0]); return 2; }
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) { perror("socket"); return 1; }

    struct ifinfo nic;
    if (get_ifinfo(fd, argv[1], &nic) < 0) return 1;

    struct sockaddr_ll ll;
    memset(&ll, 0, sizeof ll);
    ll.sll_family = AF_PACKET;
    ll.sll_ifindex = nic.ifindex;
    ll.sll_protocol = htons(ETH_P_ARP);
    ll.sll_halen = 6;
    memset(ll.sll_addr, 0xff, 6);

    uint8_t frame[sizeof(struct ether_header) + sizeof(struct ether_arp)];
    struct ether_header *eth = (void *)frame;
    struct ether_arp *arp = (void *)(frame + sizeof *eth);

    memset(eth->ether_dhost, 0xff, 6);
    memcpy(eth->ether_shost, nic.mac, 6);
    eth->ether_type = htons(ETH_P_ARP);

    memset(arp, 0, sizeof *arp);
    arp->arp_hrd = htons(ARPHRD_ETHER);
    arp->arp_pro = htons(ETH_P_IP);
    arp->arp_hln = 6;
    arp->arp_pln = 4;
    arp->arp_op  = htons(ARPOP_REQUEST);
    memcpy(arp->arp_sha, nic.mac, 6);
    memcpy(arp->arp_spa, &nic.addr, 4);

    struct found hits[MAX_HOSTS];
    int nhits = 0;

    uint32_t net_h  = ntohl(nic.addr & nic.mask);
    uint32_t bcast_h = net_h | ~ntohl(nic.mask);
    for (uint32_t a = net_h + 1; a < bcast_h; a++) {
        uint32_t tip = htonl(a);
        if (tip == nic.addr) continue;
        memcpy(arp->arp_tpa, &tip, 4);
        if (sendto(fd, frame, sizeof frame, 0, (struct sockaddr *)&ll, sizeof ll) < 0) {
            if (errno == ENOBUFS) { usleep(1000); a--; continue; }
        }
    }

    long deadline = now_ms() + 1000;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    for (;;) {
        long left = deadline - now_ms();
        if (left <= 0) break;
        int r = poll(&pfd, 1, (int)left);
        if (r <= 0) break;
        uint8_t buf[1500];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < (ssize_t)(sizeof *eth + sizeof *arp)) continue;
        struct ether_arp *r_arp = (void *)(buf + sizeof(struct ether_header));
        if (r_arp->arp_op != htons(ARPOP_REPLY)) continue;
        uint32_t sip; memcpy(&sip, r_arp->arp_spa, 4);
        int dup = 0;
        for (int i = 0; i < nhits; i++) if (hits[i].ip == sip) { dup = 1; break; }
        if (dup || nhits >= MAX_HOSTS) continue;
        hits[nhits].ip = sip;
        memcpy(hits[nhits].mac, r_arp->arp_sha, 6);
        nhits++;
    }

    qsort(hits, nhits, sizeof hits[0], cmp_found);
    for (int i = 0; i < nhits; i++) {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &hits[i].ip, ip, sizeof ip);
        printf("%s %02x:%02x:%02x:%02x:%02x:%02x\n", ip,
               hits[i].mac[0], hits[i].mac[1], hits[i].mac[2],
               hits[i].mac[3], hits[i].mac[4], hits[i].mac[5]);
    }
    return 0;
}
