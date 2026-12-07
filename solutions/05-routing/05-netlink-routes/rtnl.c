/* rtnl -- reference solution.
 *
 *   rtnl dump                 print the IPv4 unicast routes of table main
 *   rtnl add DST/LEN GATEWAY  add a route, as `ip route add DST/LEN via GATEWAY`
 *
 * dump prints one route per line, in the order the kernel sends them:
 *
 *   default via 10.5.5.1 dev eth0
 *   10.5.5.0/24 dev eth0
 *   10.5.51.0/24 via 10.5.5.1 dev eth0
 *
 * add exits 0 if the kernel accepted the route. If it did not, it prints the
 * kernel's reason to stderr and exits 1.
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
 * addresses in network byte order; either may be NULL. */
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

/* An rtnetlink socket. Binding with nl_pid 0 lets the kernel pick our address. */
static int nl_open(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) { perror("socket"); return -1; }

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { perror("bind"); return -1; }
    return fd;
}

/* Append one attribute to a message under construction. An attribute is a
 * struct rtattr (length, type) followed by its payload, and each one starts
 * on a 4-byte boundary: nlmsg_len is first rounded up, then grown. */
static int add_attr(struct nlmsghdr *nh, size_t maxlen, int type, const void *data, size_t len)
{
    size_t off = NLMSG_ALIGN(nh->nlmsg_len);
    if (off + RTA_LENGTH(len) > maxlen)
        return -1;
    struct rtattr *rta = (struct rtattr *)((char *)nh + off);
    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = off + RTA_LENGTH(len);
    return 0;
}

static int do_dump(int fd)
{
    struct {
        struct nlmsghdr nh;
        struct rtmsg rtm;
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)),
            .nlmsg_type = RTM_GETROUTE,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
            .nlmsg_seq = 1,
        },
        .rtm = { .rtm_family = AF_INET },
    };
    if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) { perror("send"); return 1; }

    /* The answer is a multipart message: any number of datagrams, each holding
     * any number of RTM_NEWROUTE messages, ended by one NLMSG_DONE. */
    char buf[32768];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0) { perror("recv"); return 1; }

        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, n); nh = NLMSG_NEXT(nh, n)) {
            if (nh->nlmsg_type == NLMSG_DONE)
                return 0;
            if (nh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = NLMSG_DATA(nh);
                fprintf(stderr, "rtnl: dump: %s\n", strerror(-e->error));
                return 1;
            }
            if (nh->nlmsg_type != RTM_NEWROUTE)
                continue;

            struct rtmsg *rtm = NLMSG_DATA(nh);
            int len = RTM_PAYLOAD(nh);
            const void *dst = NULL, *gw = NULL;
            int oif = 0;
            uint32_t table = rtm->rtm_table;

            for (struct rtattr *rta = RTM_RTA(rtm); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
                switch (rta->rta_type) {
                case RTA_DST:     dst = RTA_DATA(rta); break;
                case RTA_GATEWAY: gw = RTA_DATA(rta); break;
                case RTA_OIF:     oif = *(int *)RTA_DATA(rta); break;
                case RTA_TABLE:   table = *(uint32_t *)RTA_DATA(rta); break;
                }
            }
            /* The dump covers every table and every route type. */
            if (rtm->rtm_family != AF_INET || table != RT_TABLE_MAIN ||
                rtm->rtm_type != RTN_UNICAST)
                continue;
            print_route(dst, rtm->rtm_dst_len, gw, oif);
        }
    }
}

static int do_add(int fd, struct in_addr dst, int dst_len, struct in_addr gw)
{
    struct {
        struct nlmsghdr nh;
        struct rtmsg rtm;
        char attrs[64];
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)),
            .nlmsg_type = RTM_NEWROUTE,
            /* CREATE|EXCL: make a new route, fail if it exists. ACK: answer
             * even on success, so we know the outcome either way. */
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            .nlmsg_seq = 1,
        },
        .rtm = {
            .rtm_family = AF_INET,
            .rtm_dst_len = dst_len,
            .rtm_table = RT_TABLE_MAIN,
            .rtm_protocol = RTPROT_STATIC,
            .rtm_scope = RT_SCOPE_UNIVERSE,
            .rtm_type = RTN_UNICAST,
        },
    };
    if (add_attr(&req.nh, sizeof req, RTA_DST, &dst, sizeof dst) < 0 ||
        add_attr(&req.nh, sizeof req, RTA_GATEWAY, &gw, sizeof gw) < 0) {
        fprintf(stderr, "rtnl: message too long\n");
        return 1;
    }
    if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) { perror("send"); return 1; }

    /* The acknowledgement is an NLMSG_ERROR message whose error field is 0
     * for success or a negative errno. */
    char buf[4096];
    ssize_t n = recv(fd, buf, sizeof buf, 0);
    if (n < 0) { perror("recv"); return 1; }
    for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, n); nh = NLMSG_NEXT(nh, n)) {
        if (nh->nlmsg_type != NLMSG_ERROR)
            continue;
        struct nlmsgerr *e = NLMSG_DATA(nh);
        if (e->error == 0)
            return 0;
        fprintf(stderr, "rtnl: add: %s\n", strerror(-e->error));
        return 1;
    }
    fprintf(stderr, "rtnl: add: no acknowledgement from the kernel\n");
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
