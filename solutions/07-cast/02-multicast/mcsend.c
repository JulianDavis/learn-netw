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

/* Send `len` bytes to group:port out of the interface with index `ifindex`,
 * with IP TTL `ttl`. Returns 0, or -1 after printing a message. */
static int send_to_group(unsigned ifindex, struct in_addr group, int port, int ttl,
                         const char *msg, size_t len)
{
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr = group };
    /* For IP_MULTICAST_IF the kernel accepts a struct in_addr (an address of
     * the interface) or a struct ip_mreqn, of which it reads the address and
     * the index. The index is the unambiguous one. */
    struct ip_mreqn mr = { .imr_ifindex = (int)ifindex };
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int rc = -1;

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &mr, sizeof(mr)) < 0) {
        perror("IP_MULTICAST_IF");
        goto out;
    }
    /* Multicast datagrams do not use the socket's ordinary TTL (IP_TTL, 64 by
     * default) but a separate one that starts at 1: unless a program asks,
     * its multicast never crosses a router. */
    if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0) {
        perror("IP_MULTICAST_TTL");
        goto out;
    }
    if (sendto(fd, msg, len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto");
        goto out;
    }
    rc = 0;
out:
    close(fd);
    return rc;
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
