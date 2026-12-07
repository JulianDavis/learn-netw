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

/* Open the multicast routing socket: a raw IGMP socket on which MRT_INIT has
 * succeeded. Returns the socket, or -1 after printing a message. */
static int mrt_open(void)
{
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_IGMP);
    int on = 1;

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    /* From here on this socket is the namespace's multicast router: the
     * kernel turns on mc_forwarding and sends its questions here. A second
     * MRT_INIT in the same namespace fails with EADDRINUSE. */
    if (setsockopt(fd, IPPROTO_IP, MRT_INIT, &on, sizeof(on)) < 0) {
        perror("MRT_INIT");
        close(fd);
        return -1;
    }
    return fd;
}

/* Register the interface with index `ifindex` as virtual interface `vifi`. */
static int add_vif(int fd, int vifi, unsigned ifindex)
{
    struct vifctl vc = {
        .vifc_vifi = vifi,
        /* Name the interface by index. Without this flag the kernel looks
         * for an interface that has the address in vifc_lcl_addr. */
        .vifc_flags = VIFF_USE_IFINDEX,
        .vifc_threshold = 1,
        .vifc_lcl_ifindex = (int)ifindex,
    };

    if (setsockopt(fd, IPPROTO_IP, MRT_ADD_VIF, &vc, sizeof(vc)) < 0) {
        perror("MRT_ADD_VIF");
        return -1;
    }
    return 0;
}

/* Install the forwarding entry (src, group): accepted on VIF_IN only, sent
 * out of VIF_OUT. */
static int add_route(int fd, struct in_addr src, struct in_addr group)
{
    struct mfcctl mc = {
        .mfcc_origin = src,
        .mfcc_mcastgrp = group,
        .mfcc_parent = VIF_IN,
    };

    /* One byte per vif. 0 means "not out of this vif"; any other value is a
     * TTL threshold: the packet goes out if its TTL is greater. With 1, a
     * packet that arrives with TTL 1 stays on the link it came from. */
    mc.mfcc_ttls[VIF_OUT] = 1;
    if (setsockopt(fd, IPPROTO_IP, MRT_ADD_MFC, &mc, sizeof(mc)) < 0) {
        perror("MRT_ADD_MFC");
        return -1;
    }
    return 0;
}

/* Read one message from the routing socket and act on it. */
static void handle_message(int fd, struct in_addr group)
{
    char buf[2048], src[INET_ADDRSTRLEN], grp[INET_ADDRSTRLEN];
    ssize_t len = recv(fd, buf, sizeof(buf), 0);
    struct igmpmsg im;

    if (len < (ssize_t)sizeof(im))
        return;
    memcpy(&im, buf, sizeof(im));
    /* Two kinds of thing arrive here. The socket is a raw IGMP socket, so it
     * receives real IGMP packets, IP header first. The kernel's own messages
     * are laid out like an IP header too (struct igmpmsg overlays struct
     * iphdr), but with a zero where the protocol field would be. */
    if (im.im_mbz != 0)
        return;
    /* IGMPMSG_NOCACHE: a packet arrived and no entry matches it. */
    if (im.im_msgtype != IGMPMSG_NOCACHE || im.im_vif != VIF_IN ||
        im.im_dst.s_addr != group.s_addr)
        return;
    if (add_route(fd, im.im_src, im.im_dst) < 0)
        return;
    printf("route %s %s\n", inet_ntop(AF_INET, &im.im_src, src, sizeof(src)),
           inet_ntop(AF_INET, &im.im_dst, grp, sizeof(grp)));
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
