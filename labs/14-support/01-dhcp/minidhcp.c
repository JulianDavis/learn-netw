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
 *
 * main(), the constants, struct bootp and a few helpers are done. Implement
 * the five TODO functions.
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

/* What a server offered or acknowledged. Addresses are in network byte
 * order, as struct in_addr always is; 0 means "not given". */
struct lease {
    struct in_addr addr, mask, router, dns, server;
    uint32_t secs;              /* lease time, host byte order */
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

/* TODO 1: return a UDP socket that can talk DHCP on an interface that has
 * no address yet, or -1.
 *
 *   - SO_REUSEADDR.
 *   - SO_BROADCAST: without it sendto() to 255.255.255.255 fails with EACCES.
 *   - SO_BINDTODEVICE with ifname. The interface has no address and the
 *     namespace has no routes, so nothing else tells the kernel which link
 *     255.255.255.255 means; with the socket tied to a device the lookup
 *     succeeds. It also keeps replies on other interfaces out.
 *   - bind() to 0.0.0.0 port CLIENT_PORT. Servers answer to port 68, never
 *     to the port a request came from.
 */
static int open_socket(const char *ifname)
{
    (void)ifname;
    return -1;
}

/* Append one option (code, length, value) at p. Returns where the next goes. */
static uint8_t *put_opt(uint8_t *p, int code, const void *data, size_t len)
{
    *p++ = (uint8_t)code;
    *p++ = (uint8_t)len;
    memcpy(p, data, len);
    return p + len;
}

/* TODO 2: write a DHCPDISCOVER or DHCPREQUEST (type) into buf, which has
 * room for 576 bytes, and return the length of the message.
 *
 *   Header (struct bootp, everything not named here is zero):
 *     op BOOTREQUEST, htype HTYPE_ETHER, hlen 6
 *     xid        as given (it is only ever compared, so store it as it is)
 *     flags      FLAG_BROADCAST, big-endian: "answer me by broadcast"
 *     chaddr     the 6 bytes of mac
 *     cookie     MAGIC_COOKIE, big-endian
 *   ciaddr stays 0 in both messages: the offered address is not yours until
 *   the server has acknowledged it.
 *
 *   Options, directly after the header (put_opt()):
 *     OPT_MSG_TYPE      1 byte: type
 *     in a DHCPREQUEST only:
 *       OPT_REQUESTED_IP  4 bytes: requested   (the yiaddr of the offer)
 *       OPT_SERVER_ID     4 bytes: server      (which server's offer you take)
 *     OPT_PARAM_LIST    the option codes you want back: OPT_MASK, OPT_ROUTER, OPT_DNS
 *     OPT_END           one byte, no length
 *
 *   Return at least MIN_MESSAGE: the bytes after OPT_END are zero padding.
 */
static size_t build_message(uint8_t *buf, int type, uint32_t xid, const uint8_t mac[6],
                            struct in_addr requested, struct in_addr server)
{
    (void)buf; (void)type; (void)xid; (void)mac; (void)requested; (void)server; (void)put_opt;
    return 0;
}

/* TODO 3: decide whether the len bytes at msg are a server's reply to the
 * exchange identified by xid and mac. If so fill *l and return the DHCP
 * message type (DHCPOFFER, DHCPACK, DHCPNAK, ...); if not, return -1.
 *
 * Port 68 receives every broadcast reply on the link: answers to other
 * clients, answers to your own earlier attempts, and whatever anyone cares
 * to send. A message is yours only if all of this holds:
 *
 *   - it is at least sizeof(struct bootp) long
 *   - op is BOOTREPLY, htype HTYPE_ETHER, hlen 6
 *   - xid is your xid and the first 6 bytes of chaddr are your MAC
 *   - cookie is MAGIC_COOKIE
 *   - the options, from offset sizeof(struct bootp), are well-formed up to
 *     an OPT_END, and one of them is OPT_MSG_TYPE
 *
 * Walking the options: OPT_PAD is a single byte, skip it. OPT_END is a
 * single byte and ends the walk. Every other option is a code byte, a
 * length byte and that many bytes of value. Skip options you do not know.
 * Neither the length byte nor the value may lie beyond msg + len, and the
 * end of the message must not be reached before OPT_END: return -1.
 *
 * Take from the options (return -1 if the length is not the one given):
 *     OPT_MSG_TYPE   1 byte
 *     OPT_MASK       4 bytes                    -> l->mask
 *     OPT_SERVER_ID  4 bytes                    -> l->server
 *     OPT_LEASE      4 bytes, big-endian        -> l->secs
 *     OPT_ROUTER     4 bytes or a multiple of 4: a list, take the first -> l->router
 *     OPT_DNS        likewise                   -> l->dns
 * and from the header yiaddr -> l->addr. Start by zeroing *l.
 */
static int parse_reply(const uint8_t *msg, size_t len, uint32_t xid, const uint8_t mac[6],
                       struct lease *l)
{
    (void)msg; (void)len; (void)xid; (void)mac; (void)l;
    return -1;
}

/* Broadcast a message to the servers' port. */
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

/* TODO 4: run the exchange. Return 0 with *l filled in from the DHCPACK,
 * or -1 if TRIES attempts produced no lease.
 *
 * One attempt:
 *   1. Choose a new xid: getrandom(&xid, sizeof(xid), 0).
 *   2. Send a DHCPDISCOVER (build_message(), send_message()).
 *   3. Wait up to TIMEOUT_MS for a DHCPOFFER with wait_reply(). It returns
 *      every valid reply of this exchange whatever its type: keep waiting,
 *      with the same deadline, until the type is DHCPOFFER. No offer in
 *      time: next attempt.
 *   4. Take the first offer. Send a DHCPREQUEST with the same xid, the
 *      offer's address as the requested address and the offer's server
 *      (option 54) as the server.
 *   5. Wait up to TIMEOUT_MS for a DHCPACK or a DHCPNAK. Anything else,
 *      another server's late DHCPOFFER for one, is not the answer: keep
 *      waiting. DHCPACK: the lease is in *l, return 0. DHCPNAK or no
 *      answer: next attempt, from step 1.
 */
static int acquire(int fd, const uint8_t mac[6], struct lease *l)
{
    (void)fd; (void)mac; (void)l;
    (void)build_message; (void)send_message; (void)wait_reply; (void)now_ms;
    return -1;
}

/* Fill a struct sockaddr with an IPv4 address, as the ioctls below want it. */
static void set_addr(struct sockaddr *sa, struct in_addr a)
{
    struct sockaddr_in *sin = (struct sockaddr_in *)sa;

    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_addr = a;
}

/* TODO 5: configure the interface from the lease, with the ioctls that
 * ifconfig and route use. Return 0, or -1 if one of them fails.
 *
 * Any AF_INET socket will do as the file descriptor: socket(AF_INET,
 * SOCK_DGRAM, 0). Close it before returning.
 *
 *   struct ifreq ifr: zero it, copy ifname into ifr.ifr_name.
 *   - set_addr(&ifr.ifr_addr, l->addr), ioctl(fd, SIOCSIFADDR, &ifr).
 *     The kernel gives the new address the netmask of its class (/8 for
 *     10.x.x.x), so:
 *   - set_addr(&ifr.ifr_netmask, l->mask), ioctl(fd, SIOCSIFNETMASK, &ifr)
 *     (skip it if the lease has no mask).
 *
 *   struct rtentry rt, zeroed, for the default route (skip it if the lease
 *   has no router):
 *     rt_dst and rt_genmask   0.0.0.0 (set_addr() them: the family must be AF_INET)
 *     rt_gateway              l->router
 *     rt_flags                RTF_UP | RTF_GATEWAY
 *     rt_dev                  (char *)ifname
 *   ioctl(fd, SIOCADDRT, &rt). errno EEXIST means the route is already
 *   there, which is not a failure.
 */
static int apply_lease(const char *ifname, const struct lease *l)
{
    (void)ifname; (void)l; (void)set_addr;
    return -1;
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
