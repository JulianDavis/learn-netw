/*
 * sniff - print one line per Ethernet frame seen on an interface (lab 1.2).
 *
 *   sniff IFACE
 *
 * Output, one line per frame, forever:
 *
 *   <pkttype> <src mac> > <dst mac> 0x<ethertype> len <bytes>
 *   host 02:00:00:00:01:00 > 02:00:00:00:02:00 0x0800 len 98
 *
 * pkttype: host | broadcast | multicast | otherhost | outgoing
 *
 * Needs CAP_NET_RAW: run it through `netlab sh h2 ...`.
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

/* Format a MAC address into buf (at least 18 bytes). Returns buf. */
static const char *fmt_mac(const unsigned char *mac, char *buf)
{
    sprintf(buf, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s IFACE\n", argv[0]);
        return 2;
    }
    const char *ifname = argv[1];

    /* Without this, output to a pipe or file sits in a 4 KiB stdio buffer
     * and is lost when the process is killed. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        perror(ifname);
        return 1;
    }

    /*
     * TODO 1: open an AF_PACKET / SOCK_RAW socket that receives every
     *         EtherType. Mind the byte order of the protocol argument.
     *
     * TODO 2: bind() it to ifindex with a struct sockaddr_ll, so frames from
     *         other interfaces are not delivered. (How would you avoid
     *         receiving from all interfaces between socket() and bind()?)
     *
     * TODO 3: loop on recvfrom(), passing a struct sockaddr_ll to receive the
     *         per-frame metadata. Skip anything shorter than ETH_HLEN.
     *
     * TODO 4: map from.sll_pkttype (PACKET_HOST, PACKET_BROADCAST, ...) to a
     *         name and print the line described above. The EtherType in the
     *         frame is in network byte order. fmt_mac() needs a separate
     *         buffer for each address you print in one printf().
     */
    char example[18];
    static const unsigned char zero[ETH_ALEN];
    (void)fmt_mac(zero, example);

    fprintf(stderr, "sniff: not implemented\n");
    return 1;
}
