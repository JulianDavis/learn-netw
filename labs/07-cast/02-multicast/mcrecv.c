/* mcrecv IFACE GROUP PORT COUNT
 *
 * Join the multicast group GROUP on interface IFACE and print the first
 * COUNT datagrams that arrive for GROUP, UDP port PORT. One line each on
 * stdout, the sender's address and the payload:
 *
 *   10.7.2.1 hello
 *
 * Then leave the group and exit with status 0.
 *
 * Datagrams for the same port that were not sent to GROUP (to another group
 * this host has joined, or to one of its unicast addresses) are not printed.
 * Several receivers for the same group and port can run on one host, and
 * each of them gets every datagram.
 *
 * main() and the receive loop are done. Implement the two TODO functions.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>             /* if_nametoindex() */
#include <netinet/in.h>         /* struct ip_mreqn, IP_ADD_MEMBERSHIP, IN_MULTICAST() */
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* TODO 1: return a UDP socket that receives what is sent to group:port, with
 * the group joined on the interface with index `ifindex`. Return -1 after
 * printing a message if anything fails.
 *
 *   - SO_REUSEADDR before bind(): for UDP it lets several sockets bind the
 *     same multicast address and port, and each gets every datagram.
 *   - bind() to the group address and the port, not to INADDR_ANY. A socket
 *     bound to 0.0.0.0:PORT is also handed unicast datagrams for that port
 *     and datagrams for other groups the host has joined.
 *   - IP_ADD_MEMBERSHIP (level IPPROTO_IP) with a struct ip_mreqn:
 *     imr_multiaddr is the group, imr_ifindex the interface. Binding does
 *     not join; without the join the host drops the group's packets before
 *     any socket is looked at.
 */
static int open_receiver(unsigned ifindex, struct in_addr group, int port)
{
    (void)ifindex; (void)group; (void)port;
    fprintf(stderr, "open_receiver: not implemented\n");
    return -1;
}

/* TODO 2: give up the membership taken by open_receiver(), with
 * IP_DROP_MEMBERSHIP and the same struct ip_mreqn. (close() would also drop
 * it; here it is a step of its own so that you can watch the IGMP it sends.)
 */
static void leave_group(int fd, unsigned ifindex, struct in_addr group)
{
    (void)fd; (void)ifindex; (void)group;
}

int main(int argc, char **argv)
{
    struct in_addr group;
    unsigned ifindex;
    int port, count, fd;

    if (argc != 5) {
        fprintf(stderr, "usage: %s IFACE GROUP PORT COUNT\n", argv[0]);
        return 2;
    }
    ifindex = if_nametoindex(argv[1]);
    port = atoi(argv[3]);
    count = atoi(argv[4]);
    if (!ifindex || inet_pton(AF_INET, argv[2], &group) != 1 || !IN_MULTICAST(ntohl(group.s_addr)) ||
        port < 1 || port > 65535 || count < 1) {
        fprintf(stderr, "%s: bad interface, group (224.0.0.0 to 239.255.255.255), port or count\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);   /* a line at a time, also into a pipe */

    fd = open_receiver(ifindex, group, port);
    if (fd < 0)
        return 1;
    while (count > 0) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        char buf[1500], text[INET_ADDRSTRLEN];
        ssize_t len = recvfrom(fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &flen);

        if (len < 0) {
            perror("recvfrom");
            return 1;
        }
        buf[len] = '\0';
        printf("%s %s\n", inet_ntop(AF_INET, &from.sin_addr, text, sizeof(text)), buf);
        count--;
    }
    leave_group(fd, ifindex, group);
    close(fd);
    return 0;
}
