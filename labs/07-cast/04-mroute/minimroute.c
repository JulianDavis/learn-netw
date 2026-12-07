/* minimroute IN_IF OUT_IF GROUP
 *
 * A minimal multicast router. Datagrams for GROUP that arrive on IN_IF are
 * forwarded out of OUT_IF, whoever sends them. Nothing else is forwarded.
 *
 * The kernel does the forwarding; this program only tells it what to forward.
 * It opens the one multicast routing socket a network namespace can have,
 * registers the two interfaces as virtual interfaces ("vifs") 0 and 1, and
 * then waits. When a multicast packet arrives for which the kernel has no
 * forwarding entry, the kernel holds the packet and asks: a message appears
 * on the socket. If the packet came in on vif 0 and is for GROUP, the
 * program installs a (source, group) entry, the kernel forwards the packet
 * it was holding, and every later one from that source without asking.
 *
 * One line on stdout per entry installed:
 *
 *   route 10.7.4.11 239.1.2.3
 *
 * Runs until SIGINT or SIGTERM, then shuts multicast routing down and exits
 * with status 0.
 *
 * main() and the event loop are done. Implement the four TODO functions.
 * The structures and constants are in <linux/mroute.h>; read it.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>             /* if_nametoindex() */
#include <netinet/in.h>
#include <sys/socket.h>
#include <linux/mroute.h>       /* MRT_*, struct vifctl, struct mfcctl, struct igmpmsg */
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define VIF_IN  0
#define VIF_OUT 1

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

/* TODO 1: open the multicast routing socket and return it; -1 after printing
 * a message if that fails.
 *
 *   - socket(AF_INET, SOCK_RAW, IPPROTO_IGMP): MRT_INIT is refused on any
 *     other kind of socket.
 *   - setsockopt(fd, IPPROTO_IP, MRT_INIT, ...) with an int set to 1.
 */
static int mrt_open(void)
{
    fprintf(stderr, "mrt_open: not implemented\n");
    return -1;
}

/* TODO 2: register the interface with index `ifindex` as virtual interface
 * number `vifi`: MRT_ADD_VIF with a struct vifctl. Return 0 or -1.
 *
 *   - vifc_vifi is the vif number.
 *   - vifc_flags = VIFF_USE_IFINDEX and vifc_lcl_ifindex = ifindex name the
 *     interface by index. (Without the flag, vifc_lcl_addr must hold an
 *     address of the interface.)
 *   - vifc_threshold = 1.
 */
static int add_vif(int fd, int vifi, unsigned ifindex)
{
    (void)fd; (void)vifi; (void)ifindex;
    return -1;
}

/* TODO 3: install the forwarding entry (src, group): MRT_ADD_MFC with a
 * struct mfcctl. Return 0 or -1.
 *
 *   - mfcc_origin and mfcc_mcastgrp identify the flow.
 *   - mfcc_parent is the vif the packets must arrive on: VIF_IN.
 *   - mfcc_ttls[] has one byte per vif. 0 means "do not send out of this
 *     vif"; any other value is a TTL threshold, and a packet goes out only
 *     if its TTL is greater. Set mfcc_ttls[VIF_OUT] to 1 and leave the
 *     rest 0.
 */
static int add_route(int fd, struct in_addr src, struct in_addr group)
{
    (void)fd; (void)src; (void)group;
    return -1;
}

/* TODO 4: read one message from the routing socket (recv) and act on it.
 *
 * Two kinds of thing arrive on this socket. It is a raw IGMP socket, so it
 * receives real IGMP packets, IP header first. The kernel's own messages are
 * a struct igmpmsg, which is laid out like an IP header but has a zero
 * (im_mbz) where the protocol field would be.
 *
 *   - Ignore anything shorter than a struct igmpmsg, and anything whose
 *     im_mbz is not 0.
 *   - Act only on im_msgtype == IGMPMSG_NOCACHE ("a packet arrived and no
 *     entry matches it"), and only if the packet arrived on VIF_IN (im_vif)
 *     and is for `group` (im_dst).
 *   - Then add_route() for (im_src, im_dst) and print, on stdout:
 *         route SOURCE GROUP
 */
static void handle_message(int fd, struct in_addr group)
{
    (void)fd; (void)group; (void)add_route;
}

int main(int argc, char **argv)
{
    struct sigaction sa = { .sa_handler = on_signal };   /* no SA_RESTART: poll() returns EINTR */
    struct in_addr group;
    unsigned in_if, out_if;
    int fd, off = 0;

    if (argc != 4) {
        fprintf(stderr, "usage: %s IN_IF OUT_IF GROUP\n", argv[0]);
        return 2;
    }
    in_if = if_nametoindex(argv[1]);
    out_if = if_nametoindex(argv[2]);
    if (!in_if || !out_if || in_if == out_if || inet_pton(AF_INET, argv[3], &group) != 1 ||
        !IN_MULTICAST(ntohl(group.s_addr))) {
        fprintf(stderr, "%s: bad interface or group\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    fd = mrt_open();
    if (fd < 0)
        return 1;
    if (add_vif(fd, VIF_IN, in_if) < 0 || add_vif(fd, VIF_OUT, out_if) < 0)
        return 1;

    while (!stop) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };

        if (poll(&pfd, 1, -1) > 0 && (pfd.revents & POLLIN))
            handle_message(fd, group);
    }

    /* MRT_DONE removes the vifs and every entry and turns mc_forwarding off
     * again. Closing the socket (or dying) has the same effect. */
    setsockopt(fd, IPPROTO_IP, MRT_DONE, &off, sizeof(off));
    close(fd);
    return 0;
}
