/* rtnl
 *
 *   rtnl dump                 print the IPv4 unicast routes of table main
 *   rtnl add DST/LEN GATEWAY  add a route, as `ip route add DST/LEN via GATEWAY`
 *
 * dump prints one route per line on stdout (print_route() below does the
 * formatting), in the order the kernel sends them:
 *
 *   default via 10.5.5.1 dev eth0
 *   10.5.5.0/24 dev eth0
 *   10.5.51.0/24 via 10.5.5.1 dev eth0
 *
 * Only routes with family AF_INET, table RT_TABLE_MAIN and type RTN_UNICAST.
 *
 * add exits 0 if the kernel accepted the route. If it did not, it prints the
 * kernel's reason (strerror of the errno in the acknowledgement) to stderr
 * and exits 1.
 *
 * main(), argument parsing and print_route() are done. Implement the four
 * TODO functions. Everything you need is in <linux/netlink.h> and
 * <linux/rtnetlink.h>; `man 7 netlink`, `man 7 rtnetlink` and `man 3 netlink`
 * (the NLMSG_* macros) and `man 3 rtnetlink` (the RTA_* macros) describe it.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Print one route in the format the lab expects. dst and gw point at 4-byte
 * addresses in network byte order (the payload of an RTA_DST or RTA_GATEWAY
 * attribute); either may be NULL. oif is an interface index, or 0. */
static void print_route(const void *dst, int dst_len, const void *gw, int oif)
{
    char a[INET_ADDRSTRLEN], ifname[IF_NAMESIZE] = "?";

    if (dst_len == 0)
        printf("default");
    else
        printf("%s/%d", inet_ntop(AF_INET, dst, a, sizeof a), dst_len);
    if (gw)
        printf(" via %s", inet_ntop(AF_INET, gw, a, sizeof a));
    if (oif) {
        if_indextoname(oif, ifname);
        printf(" dev %s", ifname);
    }
    printf("\n");
}

/* ---- TODO 1: open an rtnetlink socket -------------------------------------
 * socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), then bind() it to a
 * struct sockaddr_nl with nl_family = AF_NETLINK and everything else 0 (the
 * kernel assigns the address). Return the descriptor, or -1.
 * -------------------------------------------------------------------------- */
static int nl_open(void)
{
    return -1;
}

/* ---- TODO 2: append one attribute to a message ----------------------------
 * `nh` heads a message being built in a buffer of `maxlen` bytes. The new
 * attribute starts at NLMSG_ALIGN(nh->nlmsg_len) bytes from nh. It is a
 * struct rtattr with rta_type = type and rta_len = RTA_LENGTH(len), followed
 * by `len` bytes of payload at RTA_DATA(rta). Afterwards nh->nlmsg_len must
 * cover it. Return -1 without writing anything if it does not fit.
 * -------------------------------------------------------------------------- */
static int add_attr(struct nlmsghdr *nh, size_t maxlen, int type, const void *data, size_t len)
{
    (void)nh; (void)maxlen; (void)type; (void)data; (void)len;
    return -1;
}

/* ---- TODO 3: dump the routing table ---------------------------------------
 * Request: a struct nlmsghdr immediately followed by a struct rtmsg.
 *   nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg))
 *   nlmsg_type  = RTM_GETROUTE
 *   nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP
 *   rtm_family  = AF_INET, the rest of the rtmsg zero
 * send() it, then recv() into a large buffer (32 KiB) until you are done.
 *
 * Each recv() returns one datagram holding one or more messages. Walk them:
 *   for (nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, n); nh = NLMSG_NEXT(nh, n))
 *     NLMSG_DONE   the dump is complete: return 0
 *     NLMSG_ERROR  NLMSG_DATA(nh) is a struct nlmsgerr; report it, return 1
 *     RTM_NEWROUTE NLMSG_DATA(nh) is a struct rtmsg, followed by attributes:
 *       len = RTM_PAYLOAD(nh);
 *       for (rta = RTM_RTA(rtm); RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
 *         RTA_DST      4 bytes: the prefix (absent for the default route)
 *         RTA_GATEWAY  4 bytes: the next hop (absent for on-link routes)
 *         RTA_OIF      int: output interface index
 *         RTA_TABLE    uint32_t: the table id; when present it overrides
 *                      rtm_table, which is only 8 bits wide
 *       Keep the route only if it is AF_INET, table RT_TABLE_MAIN and
 *       rtm_type RTN_UNICAST, and print it with
 *       print_route(dst, rtm->rtm_dst_len, gw, oif).
 * -------------------------------------------------------------------------- */
static int do_dump(int fd)
{
    (void)fd; (void)print_route;
    fprintf(stderr, "rtnl: dump: not implemented\n");
    return 1;
}

/* ---- TODO 4: add a route --------------------------------------------------
 * Request: nlmsghdr, rtmsg, then room for attributes, all in one struct or
 * buffer.
 *   nlmsg_type  = RTM_NEWROUTE
 *   nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
 *   rtm_family = AF_INET        rtm_dst_len  = dst_len
 *   rtm_table  = RT_TABLE_MAIN  rtm_protocol = RTPROT_STATIC
 *   rtm_scope  = RT_SCOPE_UNIVERSE   rtm_type = RTN_UNICAST
 * Attributes, with add_attr(): RTA_DST (the 4 bytes of dst) and RTA_GATEWAY
 * (the 4 bytes of gw). The kernel works out the output interface itself.
 *
 * send() it and recv() the acknowledgement: an NLMSG_ERROR message whose
 * struct nlmsgerr has error == 0 on success, or a negative errno. On failure
 * print strerror(-error) to stderr and return 1.
 * -------------------------------------------------------------------------- */
static int do_add(int fd, struct in_addr dst, int dst_len, struct in_addr gw)
{
    (void)fd; (void)dst; (void)dst_len; (void)gw; (void)add_attr;
    fprintf(stderr, "rtnl: add: not implemented\n");
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "dump") == 0) {
        int fd = nl_open();
        return fd < 0 ? 1 : do_dump(fd);
    }
    if (argc == 4 && strcmp(argv[1], "add") == 0) {
        char prefix[64];
        struct in_addr dst, gw;
        snprintf(prefix, sizeof prefix, "%s", argv[2]);
        char *slash = strchr(prefix, '/');
        int dst_len = slash ? atoi(slash + 1) : 32;
        if (slash)
            *slash = '\0';
        if (inet_pton(AF_INET, prefix, &dst) != 1 || dst_len < 0 || dst_len > 32 ||
            inet_pton(AF_INET, argv[3], &gw) != 1) {
            fprintf(stderr, "rtnl: bad address\n");
            return 2;
        }
        int fd = nl_open();
        return fd < 0 ? 1 : do_add(fd, dst, dst_len, gw);
    }
    fprintf(stderr, "usage: %s dump\n       %s add DST/LEN GATEWAY\n", argv[0], argv[0]);
    return 2;
}
