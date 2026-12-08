/* minilldp IFACE NAME [SECONDS]
 *
 * A small LLDP agent (IEEE 802.1AB). For SECONDS (default 5) it announces
 * this station on IFACE once a second, under the system name NAME, and
 * listens to what the neighbours on that link announce. Before it exits it
 * tells the neighbours that it is leaving, and prints the neighbours it
 * knows, one line per item, numbered per neighbour:
 *
 *   [1] chassis mac 02:00:00:00:02:01
 *   [1] port ifname ge-0/0/7
 *   [1] ttl 120
 *   [1] portdesc uplink to core
 *   [1] name sw-core-7f3a
 *   [1] description ExampleOS 4.2.17 ...
 *   [1] capabilities bridge router
 *   [1] management 10.14.3.1
 *   [1] vlan 30
 *
 * Only the first three lines are always there. Exit status 0, or 2 if the
 * socket could not be set up.
 *
 * main(), the table printer and the helpers are done. Implement the five
 * TODO functions.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ETH_P_LLDP_ 0x88cc      /* linux/if_ether.h calls it ETH_P_LLDP */

/* TLV types. */
#define TLV_END        0
#define TLV_CHASSIS_ID 1
#define TLV_PORT_ID    2
#define TLV_TTL        3
#define TLV_PORT_DESC  4
#define TLV_SYS_NAME   5
#define TLV_SYS_DESC   6
#define TLV_SYS_CAPS   7
#define TLV_MGMT_ADDR  8
#define TLV_ORG        127

#define CHASSIS_SUB_MAC   4
#define PORT_SUB_IFNAME   5

/* Real agents: 30 seconds and 4, a TTL of 120. A second is kinder to a lab. */
#define TX_INTERVAL 1           /* seconds between announcements */
#define TX_HOLD     4           /* TTL = TX_INTERVAL * TX_HOLD */

#define MAX_NEIGHBOURS 16
#define ID_MAX   256            /* subtype byte + up to 255 bytes of ID */
#define TEXT_MAX 256

/* Where LLDP frames go: "nearest bridge". A bridge never forwards this
 * address, so an LLDPDU travels exactly one link. */
static const uint8_t lldp_group[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e };

struct neighbour {
    int used;
    uint8_t chassis[ID_MAX];    /* the value of the chassis ID TLV: subtype, then the ID */
    size_t chassis_len;
    uint8_t port[ID_MAX];       /* likewise for the port ID TLV */
    size_t port_len;
    unsigned ttl;               /* seconds */
    long long expires;          /* now_ms() value after which the entry is dead */
    char portdesc[TEXT_MAX], name[TEXT_MAX], desc[TEXT_MAX];
    int has_caps;
    unsigned caps;              /* enabled capabilities, a bit mask */
    int has_mgmt;
    uint8_t mgmt[4];            /* IPv4 management address */
    int vlan;                   /* port VLAN ID, -1 if not announced */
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

/* TODO 1: return a packet socket that receives the LLDP frames arriving on
 * ifname and can send on it, or -1.
 *
 *   - socket(AF_PACKET, SOCK_RAW, htons(ETH_P_LLDP_)): whole frames,
 *     Ethernet header included, of this one EtherType.
 *   - bind() it to the interface: a struct sockaddr_ll with sll_family
 *     AF_PACKET, sll_protocol htons(ETH_P_LLDP_) and sll_ifindex
 *     if_nametoindex(ifname). Bound like this, send() needs no address.
 *   - Join the group: setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP)
 *     with a struct packet_mreq: mr_ifindex, mr_type PACKET_MR_MULTICAST,
 *     mr_alen 6, mr_address lldp_group. That puts the address into the
 *     interface's MAC filter (`ip maddr show`). A veth device has no filter
 *     and delivers every frame; a real NIC drops what nobody asked for.
 */
static int open_socket(const char *ifname)
{
    (void)ifname; (void)lldp_group;
    return -1;
}

/* Append a TLV at p: a 16-bit big-endian header, type in the top 7 bits
 * and length in the low 9, then the value. Returns where the next goes. */
static uint8_t *put_tlv(uint8_t *p, int type, const void *value, size_t len)
{
    *p++ = (uint8_t)(type << 1 | len >> 8);
    *p++ = (uint8_t)len;
    if (len)
        memcpy(p, value, len);
    return p + len;
}

/* TODO 2: write a whole frame into buf (at least 600 bytes) and return its
 * length: the Ethernet header, then this station's LLDPDU.
 *
 *   Ethernet: destination lldp_group, source mac, EtherType ETH_P_LLDP_.
 *
 *   TLVs, with put_tlv(), in this order (the first three are mandatory and
 *   must come first, in this order):
 *     TLV_CHASSIS_ID   the byte CHASSIS_SUB_MAC, then the 6 bytes of mac
 *     TLV_PORT_ID      the byte PORT_SUB_IFNAME, then the interface's name
 *                      (its characters, no terminating zero)
 *     TLV_TTL          ttl as 16 bits, big-endian: for how many seconds the
 *                      receiver may believe this
 *     TLV_SYS_NAME     sysname (no terminating zero); leave it out when ttl
 *                      is 0: a shutdown LLDPDU carries nothing optional
 *     TLV_END          no value
 */
static size_t build_frame(uint8_t *buf, const uint8_t mac[6], const char *ifname,
                          const char *sysname, unsigned ttl)
{
    (void)buf; (void)mac; (void)ifname; (void)sysname; (void)ttl; (void)put_tlv;
    return 0;
}

static void copy_text(char *out, const uint8_t *v, size_t len)
{
    if (len > TEXT_MAX - 1)
        len = TEXT_MAX - 1;
    for (size_t i = 0; i < len; i++)
        out[i] = v[i] >= 0x20 && v[i] < 0x7f ? (char)v[i] : '?';
    out[len] = 0;
}

/* TODO 3: decode the LLDPDU of len bytes at p (what follows the Ethernet
 * header) into *n. Return 0, or -1 if the LLDPDU has to be discarded.
 *
 * Start with memset(n, 0, sizeof(*n)) and n->vlan = -1.
 *
 * A TLV is a 16-bit big-endian header and a value: the top 7 bits of the
 * header are the type, the low 9 bits the length of the value (0 to 511).
 * Walk them until an End TLV or the end of the data, whichever comes first
 * (senders pad short frames with zeros, which is why you stop at End).
 * Discard the LLDPDU, all of it, if
 *
 *   - a header or a value does not fit in what is left of the len bytes
 *   - the first TLV is not TLV_CHASSIS_ID, the second not TLV_PORT_ID or
 *     the third not TLV_TTL; that includes there being fewer than three
 *   - one of those three types appears again later
 *   - a chassis ID or port ID is shorter than 2 bytes (a subtype and at
 *     least one byte of ID) or longer than ID_MAX; a TTL shorter than 2
 *
 * What to keep:
 *   TLV_CHASSIS_ID  the whole value -> n->chassis, n->chassis_len
 *   TLV_PORT_ID     the whole value -> n->port, n->port_len
 *   TLV_TTL         the first two bytes, big-endian -> n->ttl
 *   TLV_PORT_DESC, TLV_SYS_NAME, TLV_SYS_DESC
 *                   text, not zero-terminated on the wire: copy_text() it
 *                   into n->portdesc, n->name, n->desc
 *   TLV_SYS_CAPS    two 16-bit masks: what the system can do, and what is
 *                   enabled. The second -> n->caps, and n->has_caps = 1.
 *                   Ignore the TLV if it is shorter than 4 bytes.
 *   TLV_MGMT_ADDR   v[0] is the length of subtype plus address, v[1] the
 *                   subtype (1 is IPv4), then the address. If the TLV is at
 *                   least 6 bytes, v[0] is 5 and v[1] is 1: copy the 4
 *                   bytes to n->mgmt and set n->has_mgmt. Otherwise ignore.
 *   TLV_ORG         three bytes of OUI and a subtype say whose TLV it is.
 *                   OUI 00-80-c2, subtype 1, 6 bytes in all: the two bytes
 *                   after the subtype are the port VLAN ID -> n->vlan.
 *                   Any other: ignore.
 *   anything else   skip it. New TLV types must not break old receivers.
 */
static int parse_lldpdu(const uint8_t *p, size_t len, struct neighbour *n)
{
    (void)p; (void)len; (void)n; (void)copy_text;
    return -1;
}

/* TODO 4: enter what a neighbour just announced (*n, from parse_lldpdu())
 * into the table. `now` is a now_ms() value.
 *
 * A neighbour is identified by its chassis ID and port ID together: two
 * entries are the same neighbour if both values are equal, byte for byte,
 * lengths included. The source MAC address of the frame plays no part.
 *
 *   - n->ttl of 0 means "forget me": free the neighbour's entry if there
 *     is one (used = 0), and add nothing.
 *   - Otherwise copy *n over the neighbour's entry or, if it is new, into
 *     a free one; set used, and expires to now plus the TTL in
 *     milliseconds. If the table is full, the announcement is dropped.
 */
static void update_table(struct neighbour table[MAX_NEIGHBOURS], const struct neighbour *n, long long now)
{
    (void)table; (void)n; (void)now;
}

/* TODO 5: free every entry whose `expires` has passed. */
static void expire_table(struct neighbour table[MAX_NEIGHBOURS], long long now)
{
    (void)table; (void)now;
}

/* A chassis or port ID as text. port: 0 for a chassis ID, 1 for a port ID
 * (the two number their subtypes differently). */
static void id_text(int port, const uint8_t *id, size_t len, char *out, size_t cap)
{
    static const char *const chassis_kind[] = { NULL, "component", "ifalias", "portcomponent", "mac", "ip", "ifname", "local" };
    static const char *const port_kind[] = { NULL, "ifalias", "portcomponent", "mac", "ip", "ifname", "circuit", "local" };
    const char *kind = id[0] < 8 ? (port ? port_kind : chassis_kind)[id[0]] : NULL;
    size_t o;

    if (kind && !strcmp(kind, "mac") && len == 7) {
        snprintf(out, cap, "mac %02x:%02x:%02x:%02x:%02x:%02x", id[1], id[2], id[3], id[4], id[5], id[6]);
    } else if (kind && !strcmp(kind, "ip") && len == 6 && id[1] == 1) {
        snprintf(out, cap, "ip %u.%u.%u.%u", id[2], id[3], id[4], id[5]);
    } else if (kind && strcmp(kind, "mac") && strcmp(kind, "ip")) {
        o = (size_t)snprintf(out, cap, "%s ", kind);
        for (size_t i = 1; i < len && o + 1 < cap; i++)
            out[o++] = id[i] >= 0x20 && id[i] < 0x7f ? (char)id[i] : '?';
        out[o] = 0;
    } else {
        o = (size_t)snprintf(out, cap, "sub%u ", id[0]);
        for (size_t i = 1; i < len && o + 3 < cap; i++)
            o += (size_t)snprintf(out + o, cap - o, "%02x", id[i]);
    }
}

static void print_table(const struct neighbour table[MAX_NEIGHBOURS])
{
    static const char *const caps[] = { "other", "repeater", "bridge", "wlan", "router", "telephone", "docsis", "station" };
    char text[3 * ID_MAX];
    int k = 0;

    for (int i = 0; i < MAX_NEIGHBOURS; i++) {
        const struct neighbour *n = &table[i];

        if (!n->used)
            continue;
        k++;
        id_text(0, n->chassis, n->chassis_len, text, sizeof(text));
        printf("[%d] chassis %s\n", k, text);
        id_text(1, n->port, n->port_len, text, sizeof(text));
        printf("[%d] port %s\n", k, text);
        printf("[%d] ttl %u\n", k, n->ttl);
        if (n->portdesc[0])
            printf("[%d] portdesc %s\n", k, n->portdesc);
        if (n->name[0])
            printf("[%d] name %s\n", k, n->name);
        if (n->desc[0])
            printf("[%d] description %s\n", k, n->desc);
        if (n->has_caps) {
            printf("[%d] capabilities", k);
            for (int b = 0; b < 8; b++)
                if (n->caps & 1u << b)
                    printf(" %s", caps[b]);
            printf("\n");
        }
        if (n->has_mgmt)
            printf("[%d] management %u.%u.%u.%u\n", k, n->mgmt[0], n->mgmt[1], n->mgmt[2], n->mgmt[3]);
        if (n->vlan >= 0)
            printf("[%d] vlan %d\n", k, n->vlan);
    }
}

int main(int argc, char **argv)
{
    static struct neighbour table[MAX_NEIGHBOURS];
    uint8_t out[600], in[2048], mac[6];
    long long end, next_tx;
    const char *ifname, *sysname;
    size_t len;
    int fd;

    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: %s IFACE NAME [SECONDS]\n", argv[0]);
        return 2;
    }
    ifname = argv[1];
    sysname = argv[2];
    fd = open_socket(ifname);
    if (fd < 0 || get_mac(fd, ifname, mac) < 0) {
        perror("minilldp");
        return 2;
    }
    next_tx = now_ms();
    end = next_tx + 1000LL * (argc == 4 ? atoi(argv[3]) : 5);

    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        long long now = now_ms(), until;

        if (now >= end)
            break;
        if (now >= next_tx) {
            len = build_frame(out, mac, ifname, sysname, TX_INTERVAL * TX_HOLD);
            if (len && send(fd, out, len, 0) < 0)
                perror("minilldp: send");
            next_tx += TX_INTERVAL * 1000;
        }
        until = next_tx < end ? next_tx : end;
        if (poll(&pfd, 1, (int)(until - now)) > 0) {
            struct sockaddr_ll from;
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(fd, in, sizeof(in), 0, (struct sockaddr *)&from, &fromlen);
            struct neighbour nb;

            /* SOCK_RAW: the frame starts with its Ethernet header. */
            if (n >= 14 && from.sll_pkttype != PACKET_OUTGOING &&
                in[12] == (ETH_P_LLDP_ >> 8) && in[13] == (ETH_P_LLDP_ & 0xff) &&
                parse_lldpdu(in + 14, (size_t)n - 14, &nb) == 0)
                update_table(table, &nb, now_ms());
        }
        expire_table(table, now_ms());
    }

    /* The shutdown LLDPDU: a TTL of 0 tells the neighbours to forget us now
     * and not in TX_HOLD intervals. */
    len = build_frame(out, mac, ifname, sysname, 0);
    if (len)
        send(fd, out, len, 0);
    expire_table(table, now_ms());
    print_table(table);
    return 0;
}
