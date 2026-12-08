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

/* A packet socket that receives the LLDP frames arriving on ifname, and
 * can send on it. */
static int open_socket(const char *ifname)
{
    struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_LLDP_) };
    struct packet_mreq mreq = { .mr_type = PACKET_MR_MULTICAST, .mr_alen = 6 };
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_LLDP_));

    if (fd < 0)
        return -1;
    sll.sll_ifindex = (int)if_nametoindex(ifname);
    mreq.mr_ifindex = sll.sll_ifindex;
    memcpy(mreq.mr_address, lldp_group, 6);
    /* The membership adds the group to the interface's MAC filter. A veth
     * device has no filter and delivers everything; a real NIC would drop
     * the frames without this. */
    if (!sll.sll_ifindex ||
        bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0 ||
        setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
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

/* Write a whole frame into buf (at least 600 bytes): the Ethernet header
 * and our LLDPDU. Returns its length. */
static size_t build_frame(uint8_t *buf, const uint8_t mac[6], const char *ifname,
                          const char *sysname, unsigned ttl)
{
    uint8_t id[1 + IFNAMSIZ], t[2] = { (uint8_t)(ttl >> 8), (uint8_t)ttl };
    uint8_t *p = buf;
    size_t n;

    memcpy(p, lldp_group, 6);
    memcpy(p + 6, mac, 6);
    p[12] = ETH_P_LLDP_ >> 8;
    p[13] = ETH_P_LLDP_ & 0xff;
    p += 14;

    id[0] = CHASSIS_SUB_MAC;
    memcpy(id + 1, mac, 6);
    p = put_tlv(p, TLV_CHASSIS_ID, id, 7);

    n = strnlen(ifname, IFNAMSIZ);
    id[0] = PORT_SUB_IFNAME;
    memcpy(id + 1, ifname, n);
    p = put_tlv(p, TLV_PORT_ID, id, 1 + n);

    p = put_tlv(p, TLV_TTL, t, 2);
    if (ttl) {                                  /* a shutdown LLDPDU carries nothing else */
        n = strnlen(sysname, 255);
        p = put_tlv(p, TLV_SYS_NAME, sysname, n);
    }
    p = put_tlv(p, TLV_END, NULL, 0);
    return (size_t)(p - buf);
}

static void copy_text(char *out, const uint8_t *v, size_t len)
{
    if (len > TEXT_MAX - 1)
        len = TEXT_MAX - 1;
    for (size_t i = 0; i < len; i++)
        out[i] = v[i] >= 0x20 && v[i] < 0x7f ? (char)v[i] : '?';
    out[len] = 0;
}

/* Decode the LLDPDU of len bytes at p (what follows the Ethernet header)
 * into *n. Returns 0, or -1 if it has to be discarded. */
static int parse_lldpdu(const uint8_t *p, size_t len, struct neighbour *n)
{
    size_t i = 0;
    int count = 0;

    memset(n, 0, sizeof(*n));
    n->vlan = -1;
    while (i < len) {
        const uint8_t *v;
        size_t l;
        int type;

        if (i + 2 > len)
            return -1;                          /* half a TLV header */
        type = p[i] >> 1;
        l = (size_t)(p[i] & 1) << 8 | p[i + 1];
        v = p + i + 2;
        if (i + 2 + l > len)
            return -1;                          /* the value runs past the end */
        i += 2 + l;
        count++;

        /* The first three TLVs are fixed, and may not come again. */
        if (count == 1 && type != TLV_CHASSIS_ID)
            return -1;
        if (count == 2 && type != TLV_PORT_ID)
            return -1;
        if (count == 3 && type != TLV_TTL)
            return -1;
        if (count > 3 && (type == TLV_CHASSIS_ID || type == TLV_PORT_ID || type == TLV_TTL))
            return -1;

        switch (type) {
        case TLV_END:
            return count > 3 ? 0 : -1;
        case TLV_CHASSIS_ID:
            if (l < 2 || l > ID_MAX)
                return -1;
            memcpy(n->chassis, v, l);
            n->chassis_len = l;
            break;
        case TLV_PORT_ID:
            if (l < 2 || l > ID_MAX)
                return -1;
            memcpy(n->port, v, l);
            n->port_len = l;
            break;
        case TLV_TTL:
            if (l < 2)
                return -1;
            n->ttl = (unsigned)v[0] << 8 | v[1];
            break;
        case TLV_PORT_DESC:
            copy_text(n->portdesc, v, l);
            break;
        case TLV_SYS_NAME:
            copy_text(n->name, v, l);
            break;
        case TLV_SYS_DESC:
            copy_text(n->desc, v, l);
            break;
        case TLV_SYS_CAPS:                      /* system capabilities, enabled capabilities */
            if (l >= 4) {
                n->has_caps = 1;
                n->caps = (unsigned)v[2] << 8 | v[3];
            }
            break;
        case TLV_MGMT_ADDR:
            /* length of what follows (subtype + address), the subtype (1:
             * IPv4), the address; then interface numbering and an OID. */
            if (l >= 6 && v[0] == 5 && v[1] == 1) {
                n->has_mgmt = 1;
                memcpy(n->mgmt, v + 2, 4);
            }
            break;
        case TLV_ORG:
            /* a 3-byte OUI and a subtype say whose TLV this is. 00-80-c2
             * subtype 1 is IEEE 802.1's port VLAN ID. */
            if (l == 6 && v[0] == 0x00 && v[1] == 0x80 && v[2] == 0xc2 && v[3] == 1)
                n->vlan = v[4] << 8 | v[5];
            break;
        default:
            break;                              /* a TLV we do not know: skip it */
        }
    }
    return count >= 3 ? 0 : -1;                 /* the frame ended without an End TLV */
}

static int same_neighbour(const struct neighbour *a, const struct neighbour *b)
{
    return a->chassis_len == b->chassis_len && a->port_len == b->port_len &&
           !memcmp(a->chassis, b->chassis, a->chassis_len) &&
           !memcmp(a->port, b->port, a->port_len);
}

/* Enter what a neighbour just announced into the table. */
static void update_table(struct neighbour table[MAX_NEIGHBOURS], const struct neighbour *n, long long now)
{
    struct neighbour *slot = NULL;

    for (int i = 0; i < MAX_NEIGHBOURS; i++)
        if (table[i].used && same_neighbour(&table[i], n))
            slot = &table[i];
    if (n->ttl == 0) {                          /* "I am going away" */
        if (slot)
            slot->used = 0;
        return;
    }
    for (int i = 0; i < MAX_NEIGHBOURS && !slot; i++)
        if (!table[i].used)
            slot = &table[i];
    if (!slot)
        return;                                 /* full: a table has a size, an attacker has time */
    *slot = *n;
    slot->used = 1;
    slot->expires = now + n->ttl * 1000LL;
}

/* Forget the neighbours that have not been heard from for their TTL. */
static void expire_table(struct neighbour table[MAX_NEIGHBOURS], long long now)
{
    for (int i = 0; i < MAX_NEIGHBOURS; i++)
        if (table[i].used && table[i].expires <= now)
            table[i].used = 0;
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
