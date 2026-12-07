/* mcsend IFACE GROUP PORT TTL MESSAGE
 *
 * Send one UDP datagram carrying MESSAGE to the multicast group GROUP, port
 * PORT, out of interface IFACE, with the IP TTL set to TTL.
 *
 * Sending to a group needs no membership: any host can send to any group.
 * What a sender has to decide is which interface the datagram leaves by and
 * how far it may travel.
 *
 * Exit status 0 if the datagram was sent, 1 if not, 2 for a usage error.
 *
 * main() is done. Implement send_to_group().
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>             /* if_nametoindex() */
#include <netinet/in.h>         /* struct ip_mreqn, IP_MULTICAST_*, IN_MULTICAST() */
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* TODO: send `len` bytes to group:port out of the interface with index
 * `ifindex`, with IP TTL `ttl`. Return 0, or -1 after printing a message.
 *
 *   - A UDP socket. No bind(), no membership: sending needs neither.
 *   - IP_MULTICAST_IF (level IPPROTO_IP) chooses the outgoing interface.
 *     Give it a struct ip_mreqn with imr_ifindex set and the rest zero.
 *     This host has no route that covers multicast addresses, so without
 *     the option sendto() fails: look at the errno once.
 *   - IP_MULTICAST_TTL (level IPPROTO_IP) takes an int. The ordinary IP_TTL
 *     does not apply to multicast.
 *   - sendto() the group address and port.
 */
static int send_to_group(unsigned ifindex, struct in_addr group, int port, int ttl,
                         const char *msg, size_t len)
{
    (void)ifindex; (void)group; (void)port; (void)ttl; (void)msg; (void)len;
    fprintf(stderr, "send_to_group: not implemented\n");
    return -1;
}

int main(int argc, char **argv)
{
    struct in_addr group;
    unsigned ifindex;
    int port, ttl;

    if (argc != 6) {
        fprintf(stderr, "usage: %s IFACE GROUP PORT TTL MESSAGE\n", argv[0]);
        return 2;
    }
    ifindex = if_nametoindex(argv[1]);
    port = atoi(argv[3]);
    ttl = atoi(argv[4]);
    if (!ifindex || inet_pton(AF_INET, argv[2], &group) != 1 || !IN_MULTICAST(ntohl(group.s_addr)) ||
        port < 1 || port > 65535 || ttl < 0 || ttl > 255) {
        fprintf(stderr, "%s: bad interface, group (224.0.0.0 to 239.255.255.255), port or TTL\n", argv[0]);
        return 2;
    }
    return send_to_group(ifindex, group, port, ttl, argv[5], strlen(argv[5])) < 0 ? 1 : 0;
}
