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

/* A UDP socket that receives what is sent to group:port, with the group
 * joined on the interface with index `ifindex`. Returns the socket, or -1
 * after printing a message. */
static int open_receiver(unsigned ifindex, struct in_addr group, int port)
{
    /* Binding to the group address, not INADDR_ANY, is what keeps other
     * traffic for this port out: a socket bound to 0.0.0.0:PORT is handed
     * unicast datagrams and, on Linux, datagrams for every group that any
     * socket on the host has joined (IP_MULTICAST_ALL, on by default). */
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr = group };
    struct ip_mreqn mr = { .imr_multiaddr = group, .imr_ifindex = (int)ifindex };
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int on = 1;

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    /* For UDP sockets bound to a multicast address, SO_REUSEADDR lets several
     * sockets bind the same address and port; each gets a copy of every
     * datagram. */
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
        perror("SO_REUSEADDR");
        goto fail;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        goto fail;
    }
    /* The join is what makes the host receive the group at all: the kernel
     * adds the group to the interface (ip maddr), programs the multicast MAC
     * into the device's receive filter and announces the membership with an
     * IGMP report. It is a property of the interface; the socket only holds
     * a reference to it. */
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) {
        perror("IP_ADD_MEMBERSHIP");
        goto fail;
    }
    return fd;
fail:
    close(fd);
    return -1;
}

/* Give up the membership taken by open_receiver(). close() would do the
 * same; doing it explicitly makes the IGMP leave visible as a step. */
static void leave_group(int fd, unsigned ifindex, struct in_addr group)
{
    struct ip_mreqn mr = { .imr_multiaddr = group, .imr_ifindex = (int)ifindex };

    if (setsockopt(fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mr, sizeof(mr)) < 0)
        perror("IP_DROP_MEMBERSHIP");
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
