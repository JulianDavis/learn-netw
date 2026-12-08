/* minidhcp IFACE
 *
 * A DHCP client: obtain a lease for IFACE (DISCOVER, OFFER, REQUEST, ACK),
 * print it, and configure the interface with it: address, netmask and a
 * default route through the router the server named.
 *
 * On stdout, once a lease has been acknowledged:
 *
 *   address 10.14.1.117
 *   netmask 255.255.255.0
 *   router 10.14.1.1
 *   dns 10.14.1.2
 *   lease 600
 *   server 10.14.1.2
 *
 * Exit status 0 with a lease applied, 1 if no server gave one, 2 for
 * anything else (usage, a socket or ioctl that failed).
 *
 * The interface must be up. It needs no address: that is the point.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/route.h>          /* struct rtentry, RTF_* */
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SERVER_PORT 67
#define CLIENT_PORT 68

#define BOOTREQUEST 1
#define BOOTREPLY   2
#define HTYPE_ETHER 1
#define FLAG_BROADCAST 0x8000
#define MAGIC_COOKIE   0x63825363u
#define MIN_MESSAGE    300      /* BOOTP's minimum; some relays drop less */

enum { DHCPDISCOVER = 1, DHCPOFFER, DHCPREQUEST, DHCPDECLINE, DHCPACK, DHCPNAK, DHCPRELEASE };

enum {
    OPT_PAD = 0, OPT_MASK = 1, OPT_ROUTER = 3, OPT_DNS = 6,
    OPT_REQUESTED_IP = 50, OPT_LEASE = 51, OPT_MSG_TYPE = 53, OPT_SERVER_ID = 54,
    OPT_PARAM_LIST = 55, OPT_END = 255,
};

#define TRIES      4            /* DISCOVERs before giving up */
#define TIMEOUT_MS 1000         /* how long to wait for each answer */

/* The fixed part of every message, RFC 2131 figure 1. Options follow it.
 * All multi-byte fields are big-endian on the wire. */
struct bootp {
    uint8_t  op;                /* BOOTREQUEST from a client, BOOTREPLY from a server */
    uint8_t  htype;             /* hardware type: 1, Ethernet */
    uint8_t  hlen;              /* hardware address length: 6 */
    uint8_t  hops;              /* 0; relays count here */
    uint32_t xid;               /* chosen by the client, echoed by the server */
    uint16_t secs;
    uint16_t flags;             /* FLAG_BROADCAST or 0 */
    uint32_t ciaddr;            /* the client's address, if it already has one */
    uint32_t yiaddr;            /* "your" address: what the server hands out */
    uint32_t siaddr;
    uint32_t giaddr;            /* set by a relay agent */
    uint8_t  chaddr[16];        /* the client's hardware address, zero-padded */
    uint8_t  sname[64];
    uint8_t  file[128];
    uint32_t cookie;            /* MAGIC_COOKIE: what follows is DHCP options */
} __attribute__((packed));

_Static_assert(sizeof(struct bootp) == 240, "struct bootp must be 240 bytes");

struct lease {
    struct in_addr addr, mask, router, dns, server;
    uint32_t secs;
};

static long long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int get_mac(int fd, const char *ifname, uint8_t mac[6])
{
    struct ifreq ifr;

    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0)
        return -1;
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

/* A UDP socket that can talk DHCP on an interface that has no address:
 * SO_REUSEADDR, SO_BROADCAST (or sendto() to 255.255.255.255 fails with
 * EACCES), SO_BINDTODEVICE (the route lookup for 255.255.255.255 has no
 * other way to find the interface, and nothing else would stop replies on
 * other interfaces from landing here), bound to 0.0.0.0 port 68. */
static int open_socket(const char *ifname)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(CLIENT_PORT) };
    int one = 1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, strlen(ifname) + 1) < 0 ||
        bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint8_t *put_opt(uint8_t *p, int code, const void *data, size_t len)
{
    *p++ = (uint8_t)code;
    *p++ = (uint8_t)len;
    memcpy(p, data, len);
    return p + len;
}

/* Write a DHCPDISCOVER or DHCPREQUEST into buf (at least 576 bytes) and
 * return its length. */
static size_t build_message(uint8_t *buf, int type, uint32_t xid, const uint8_t mac[6],
                            struct in_addr requested, struct in_addr server)
{
    static const uint8_t params[] = { OPT_MASK, OPT_ROUTER, OPT_DNS };
    struct bootp *b = (struct bootp *)buf;
    uint8_t *p = buf + sizeof(*b);
    uint8_t t = (uint8_t)type;
    size_t len;

    memset(buf, 0, 576);
    b->op = BOOTREQUEST;
    b->htype = HTYPE_ETHER;
    b->hlen = 6;
    b->xid = xid;
    b->flags = htons(FLAG_BROADCAST);
    memcpy(b->chaddr, mac, 6);
    b->cookie = htonl(MAGIC_COOKIE);

    p = put_opt(p, OPT_MSG_TYPE, &t, 1);
    if (type == DHCPREQUEST) {
        /* ciaddr stays 0: the address is not ours until the ACK. */
        p = put_opt(p, OPT_REQUESTED_IP, &requested, 4);
        p = put_opt(p, OPT_SERVER_ID, &server, 4);
    }
    p = put_opt(p, OPT_PARAM_LIST, params, sizeof(params));
    *p++ = OPT_END;
    len = (size_t)(p - buf);
    return len < MIN_MESSAGE ? MIN_MESSAGE : len;
}

/* Is msg a reply to the exchange (xid, mac)? Returns its DHCP message type
 * and fills *l, or -1 if it is not for us or is malformed. */
static int parse_reply(const uint8_t *msg, size_t len, uint32_t xid, const uint8_t mac[6],
                       struct lease *l)
{
    const struct bootp *b = (const struct bootp *)msg;
    int type = -1;
    size_t i = sizeof(*b);

    if (len < sizeof(*b))
        return -1;
    if (b->op != BOOTREPLY || b->htype != HTYPE_ETHER || b->hlen != 6)
        return -1;
    if (b->xid != xid || memcmp(b->chaddr, mac, 6) != 0)
        return -1;
    if (ntohl(b->cookie) != MAGIC_COOKIE)
        return -1;

    memset(l, 0, sizeof(*l));
    l->addr.s_addr = b->yiaddr;
    for (;;) {
        uint8_t code, n;
        const uint8_t *v;

        if (i >= len)
            return -1;                  /* ran off the end without OPT_END */
        code = msg[i];
        if (code == OPT_END)
            break;
        if (code == OPT_PAD) {
            i++;
            continue;
        }
        if (i + 2 > len)
            return -1;                  /* no room for the length byte */
        n = msg[i + 1];
        if (i + 2 + n > len)
            return -1;                  /* the value runs past the end */
        v = msg + i + 2;
        switch (code) {
        case OPT_MSG_TYPE:
            if (n != 1)
                return -1;
            type = v[0];
            break;
        case OPT_MASK:
            if (n != 4)
                return -1;
            memcpy(&l->mask, v, 4);
            break;
        case OPT_SERVER_ID:
            if (n != 4)
                return -1;
            memcpy(&l->server, v, 4);
            break;
        case OPT_LEASE:
            if (n != 4)
                return -1;
            l->secs = (uint32_t)v[0] << 24 | (uint32_t)v[1] << 16 | (uint32_t)v[2] << 8 | v[3];
            break;
        case OPT_ROUTER:                /* a list of addresses: take the first */
            if (n < 4 || n % 4)
                return -1;
            memcpy(&l->router, v, 4);
            break;
        case OPT_DNS:
            if (n < 4 || n % 4)
                return -1;
            memcpy(&l->dns, v, 4);
            break;
        }
        i += 2u + n;
    }
    return type;                        /* -1 if there was no message type */
}

static int send_message(int fd, const uint8_t *buf, size_t len)
{
    struct sockaddr_in to = {
        .sin_family = AF_INET,
        .sin_port = htons(SERVER_PORT),
        .sin_addr.s_addr = htonl(INADDR_BROADCAST),
    };

    return sendto(fd, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0 ? -1 : 0;
}

/* Wait until `deadline` (a now_ms() value) for the next datagram that
 * parse_reply() accepts. Returns its message type with *l filled in, or 0
 * when the time is up. */
static int wait_reply(int fd, uint32_t xid, const uint8_t mac[6], struct lease *l, long long deadline)
{
    uint8_t buf[1500];

    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        long long left = deadline - now_ms();
        ssize_t n;
        int type;

        if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
            return 0;
        n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0)
            continue;
        type = parse_reply(buf, (size_t)n, xid, mac, l);
        if (type > 0)
            return type;
    }
}

/* Run the exchange. Returns 0 with *l filled in from the DHCPACK, -1 if no
 * lease was obtained in TRIES attempts. */
static int acquire(int fd, const uint8_t mac[6], struct lease *l)
{
    uint8_t buf[576];
    struct in_addr none = { 0 };

    for (int try = 0; try < TRIES; try++) {
        struct lease offer;
        uint32_t xid;
        long long deadline;
        size_t len;
        int type;

        /* A new transaction ID for every attempt: answers to an abandoned
         * attempt must not be taken for answers to this one. */
        if (getrandom(&xid, sizeof(xid), 0) != sizeof(xid))
            return -1;

        len = build_message(buf, DHCPDISCOVER, xid, mac, none, none);
        if (send_message(fd, buf, len) < 0)
            return -1;
        deadline = now_ms() + TIMEOUT_MS;
        do
            type = wait_reply(fd, xid, mac, &offer, deadline);
        while (type > 0 && type != DHCPOFFER);
        if (type <= 0)
            continue;                   /* nobody offered: again */

        /* The first usable offer wins. The REQUEST is broadcast as well: it
         * tells the chosen server "yes" and every other server "no". */
        len = build_message(buf, DHCPREQUEST, xid, mac, offer.addr, offer.server);
        if (send_message(fd, buf, len) < 0)
            return -1;
        deadline = now_ms() + TIMEOUT_MS;
        do
            type = wait_reply(fd, xid, mac, l, deadline);
        while (type > 0 && type != DHCPACK && type != DHCPNAK);
        if (type == DHCPACK)
            return 0;
        /* DHCPNAK or silence: back to the start. */
    }
    return -1;
}

static void set_addr(struct sockaddr *sa, struct in_addr a)
{
    struct sockaddr_in *sin = (struct sockaddr_in *)sa;

    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_addr = a;
}

/* Give the interface the lease's address and netmask and add a default
 * route through its router, with the ioctls ifconfig and route use. */
static int apply_lease(const char *ifname, const struct lease *l)
{
    struct in_addr any = { 0 };
    struct ifreq ifr;
    struct rtentry rt;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int rc = -1;

    if (fd < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    /* The address first: the kernel gives it the netmask of its class (/8
     * for 10.x.x.x) until SIOCSIFNETMASK says otherwise. */
    set_addr(&ifr.ifr_addr, l->addr);
    if (ioctl(fd, SIOCSIFADDR, &ifr) < 0)
        goto out;
    if (l->mask.s_addr) {
        set_addr(&ifr.ifr_netmask, l->mask);
        if (ioctl(fd, SIOCSIFNETMASK, &ifr) < 0)
            goto out;
    }

    if (l->router.s_addr) {
        memset(&rt, 0, sizeof(rt));
        set_addr(&rt.rt_dst, any);              /* 0.0.0.0/0: the default route */
        set_addr(&rt.rt_genmask, any);
        set_addr(&rt.rt_gateway, l->router);
        rt.rt_flags = RTF_UP | RTF_GATEWAY;
        rt.rt_dev = (char *)ifname;
        if (ioctl(fd, SIOCADDRT, &rt) < 0 && errno != EEXIST)
            goto out;
    }
    rc = 0;
out:
    close(fd);
    return rc;
}

int main(int argc, char **argv)
{
    struct lease l;
    uint8_t mac[6];
    int fd;

    if (argc != 2) {
        fprintf(stderr, "usage: %s IFACE\n", argv[0]);
        return 2;
    }
    fd = open_socket(argv[1]);
    if (fd < 0) {
        perror("minidhcp: socket");
        return 2;
    }
    if (get_mac(fd, argv[1], mac) < 0) {
        perror("minidhcp: SIOCGIFHWADDR");
        return 2;
    }
    if (acquire(fd, mac, &l) < 0) {
        fprintf(stderr, "minidhcp: no lease\n");
        return 1;
    }
    printf("address %s\n", inet_ntoa(l.addr));
    printf("netmask %s\n", inet_ntoa(l.mask));
    printf("router %s\n", inet_ntoa(l.router));
    printf("dns %s\n", inet_ntoa(l.dns));
    printf("lease %u\n", l.secs);
    printf("server %s\n", inet_ntoa(l.server));
    fflush(stdout);
    if (apply_lease(argv[1], &l) < 0) {
        perror("minidhcp: configuring the interface");
        return 2;
    }
    return 0;
}
