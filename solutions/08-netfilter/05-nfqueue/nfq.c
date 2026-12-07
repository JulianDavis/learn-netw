/* nfq QUEUE
 *
 * Decide the fate of packets in user space. A rule in the kernel
 * ("... queue num QUEUE") hands every matching packet to the program bound
 * to that queue and holds it until the program returns a verdict.
 *
 * This program looks at IPv4/UDP packets:
 *
 *   payload starts with "drop"      verdict drop
 *   payload starts with "upper:"    the rest of the payload is rewritten in
 *                                   upper case, the UDP checksum corrected,
 *                                   and the changed packet accepted
 *   anything else                   accepted unchanged
 *
 * and prints one line per UDP packet:
 *
 *   10.8.5.2:40000 > 10.8.6.2:9000 len 11 accept
 *   10.8.5.2:40000 > 10.8.6.2:9000 len 7 drop
 *   10.8.5.2:40000 > 10.8.6.2:9000 len 15 rewrite
 *
 * (len is the UDP payload length). Packets that are not IPv4/UDP are
 * accepted without a line. Runs until killed.
 *
 * The protocol is nfnetlink_queue: netlink messages on a NETLINK_NETFILTER
 * socket, defined in <linux/netfilter/nfnetlink_queue.h>. No library.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/socket.h>
#include <linux/netfilter.h>                    /* NF_DROP, NF_ACCEPT */
#include <linux/netfilter/nfnetlink.h>          /* struct nfgenmsg, NFNL_SUBSYS_QUEUE */
#include <linux/netfilter/nfnetlink_queue.h>    /* NFQNL_*, NFQA_* */
#include <linux/netlink.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BUFSZ 70000

/* A netlink message under construction: header, nfgenmsg, then attributes. */
struct msg {
    union {
        struct nlmsghdr nlh;
        uint8_t raw[BUFSZ];
    };
};

static uint32_t seq;

static void msg_init(struct msg *m, int type, int flags, unsigned queue)
{
    struct nfgenmsg *g;

    memset(m, 0, NLMSG_SPACE(sizeof(*g)));
    m->nlh.nlmsg_len = NLMSG_LENGTH(sizeof(*g));
    m->nlh.nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | type;
    m->nlh.nlmsg_flags = NLM_F_REQUEST | flags;
    m->nlh.nlmsg_seq = ++seq;
    g = NLMSG_DATA(&m->nlh);
    g->nfgen_family = AF_UNSPEC;
    g->version = NFNETLINK_V0;
    g->res_id = htons(queue);       /* the queue number travels here */
}

static void msg_attr(struct msg *m, int type, const void *data, size_t len)
{
    struct nlattr *a = (struct nlattr *)(m->raw + NLMSG_ALIGN(m->nlh.nlmsg_len));

    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + len;
    memcpy((uint8_t *)a + NLA_HDRLEN, data, len);
    memset((uint8_t *)a + a->nla_len, 0, NLA_ALIGN(a->nla_len) - a->nla_len);
    m->nlh.nlmsg_len = NLMSG_ALIGN(m->nlh.nlmsg_len) + NLA_ALIGN(a->nla_len);
}

/* Send a request that asked for an acknowledgement and return 0 or -errno. */
static int msg_send_ack(int fd, struct msg *m)
{
    uint8_t buf[4096];
    ssize_t n;

    if (send(fd, m, m->nlh.nlmsg_len, 0) < 0)
        return -errno;
    for (;;) {
        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;

        n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0)
            return -errno;
        if (!NLMSG_OK(nlh, (size_t)n) || nlh->nlmsg_type != NLMSG_ERROR)
            continue;               /* a packet that was already queued: not ours */
        return ((struct nlmsgerr *)NLMSG_DATA(nlh))->error;
    }
}

/* Bind this socket to the queue and ask for whole packets. */
static int queue_bind(int fd, unsigned queue)
{
    static struct msg m;
    struct nfqnl_msg_config_cmd cmd = { .command = NFQNL_CFG_CMD_BIND, .pf = htons(AF_INET) };
    struct nfqnl_msg_config_params params = { .copy_range = htonl(0xffff), .copy_mode = NFQNL_COPY_PACKET };
    int err;

    msg_init(&m, NFQNL_MSG_CONFIG, NLM_F_ACK, queue);
    msg_attr(&m, NFQA_CFG_CMD, &cmd, sizeof(cmd));
    err = msg_send_ack(fd, &m);
    if (err)
        return err;

    msg_init(&m, NFQNL_MSG_CONFIG, NLM_F_ACK, queue);
    msg_attr(&m, NFQA_CFG_PARAMS, &params, sizeof(params));
    return msg_send_ack(fd, &m);
}

static int send_verdict(int fd, unsigned queue, uint32_t id, uint32_t verdict,
                        const uint8_t *pkt, size_t len)
{
    static struct msg m;
    struct nfqnl_msg_verdict_hdr vh = { .verdict = htonl(verdict), .id = htonl(id) };

    msg_init(&m, NFQNL_MSG_VERDICT, 0, queue);
    msg_attr(&m, NFQA_VERDICT_HDR, &vh, sizeof(vh));
    if (pkt)                        /* a replacement for the packet's bytes */
        msg_attr(&m, NFQA_PAYLOAD, pkt, len);
    return send(fd, &m, m.nlh.nlmsg_len, 0) < 0 ? -1 : 0;
}

/* The Internet checksum over two pieces: a pseudo-header and the datagram. */
static uint16_t csum(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    uint32_t sum = 0;
    size_t i;

    for (i = 0; i + 1 < alen; i += 2)       /* alen is even */
        sum += a[i] << 8 | a[i + 1];
    for (i = 0; i + 1 < blen; i += 2)
        sum += b[i] << 8 | b[i + 1];
    if (blen & 1)
        sum += b[blen - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

/* Look at one packet (an IPv4 packet, starting at its IP header). Returns
 * NF_DROP or NF_ACCEPT and sets *changed if the bytes were modified. */
static uint32_t decide(uint8_t *pkt, size_t len, int *changed)
{
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    uint8_t pseudo[12], *u, *data;
    size_t ihl, ulen, dlen;
    const char *what = "accept";
    uint32_t verdict = NF_ACCEPT;
    uint16_t sum;

    *changed = 0;
    if (len < 20 || pkt[0] >> 4 != 4)
        return NF_ACCEPT;
    ihl = (pkt[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl + 8 || pkt[9] != IPPROTO_UDP)
        return NF_ACCEPT;
    if ((pkt[6] << 8 | pkt[7]) & 0x3fff)    /* a fragment: no complete datagram here */
        return NF_ACCEPT;
    u = pkt + ihl;
    ulen = u[4] << 8 | u[5];
    if (ulen < 8 || ihl + ulen > len)
        return NF_ACCEPT;
    data = u + 8;
    dlen = ulen - 8;

    if (dlen >= 4 && !memcmp(data, "drop", 4)) {
        verdict = NF_DROP;
        what = "drop";
    } else if (dlen >= 6 && !memcmp(data, "upper:", 6)) {
        for (size_t i = 6; i < dlen; i++)
            if (data[i] >= 'a' && data[i] <= 'z')
                data[i] -= 'a' - 'A';
        /* The checksum covers the payload. Recompute it over the
         * pseudo-header (addresses, protocol, UDP length) and the datagram
         * with the checksum field zeroed. A result of 0 is sent as 0xffff. */
        memcpy(pseudo, pkt + 12, 8);
        pseudo[8] = 0;
        pseudo[9] = IPPROTO_UDP;
        pseudo[10] = ulen >> 8;
        pseudo[11] = ulen & 0xff;
        u[6] = u[7] = 0;
        sum = csum(pseudo, sizeof(pseudo), u, ulen);
        if (!sum)
            sum = 0xffff;
        u[6] = sum >> 8;
        u[7] = sum & 0xff;
        *changed = 1;
        what = "rewrite";
    }
    inet_ntop(AF_INET, pkt + 12, src, sizeof(src));
    inet_ntop(AF_INET, pkt + 16, dst, sizeof(dst));
    printf("%s:%u > %s:%u len %zu %s\n", src, u[0] << 8 | u[1], dst, u[2] << 8 | u[3], dlen, what);
    return verdict;
}

/* One netlink message from the kernel: find the packet id and the payload
 * among its attributes, decide, answer. */
static void handle_packet(int fd, unsigned queue, struct nlmsghdr *nlh)
{
    struct nfqnl_msg_packet_hdr *ph = NULL;
    uint8_t *payload = NULL;
    size_t plen = 0;
    int left, changed = 0;
    struct nlattr *a;
    uint32_t verdict;

    if (nlh->nlmsg_type != ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET))
        return;
    left = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(struct nfgenmsg));
    a = (struct nlattr *)((uint8_t *)nlh + NLMSG_LENGTH(sizeof(struct nfgenmsg)));
    while (left >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN && a->nla_len <= left) {
        void *data = (uint8_t *)a + NLA_HDRLEN;
        size_t dlen = a->nla_len - NLA_HDRLEN;

        switch (a->nla_type & NLA_TYPE_MASK) {
        case NFQA_PACKET_HDR:
            if (dlen >= sizeof(*ph))
                ph = data;
            break;
        case NFQA_PAYLOAD:
            payload = data;
            plen = dlen;
            break;
        }
        left -= NLA_ALIGN(a->nla_len);
        a = (struct nlattr *)((uint8_t *)a + NLA_ALIGN(a->nla_len));
    }
    if (!ph)
        return;
    /* Every packet handed to us must get a verdict, or it stays in the
     * kernel's queue forever (and the queue fills up). */
    verdict = payload ? decide(payload, plen, &changed) : NF_ACCEPT;
    send_verdict(fd, queue, ntohl(ph->packet_id), verdict, changed ? payload : NULL, plen);
}

int main(int argc, char **argv)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    static uint8_t buf[BUFSZ];
    unsigned queue;
    int fd, err;

    if (argc != 2) {
        fprintf(stderr, "usage: %s QUEUE\n", argv[0]);
        return 2;
    }
    queue = (unsigned)atoi(argv[1]);
    setvbuf(stdout, NULL, _IOLBF, 0);

    fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("netlink socket");
        return 1;
    }
    err = queue_bind(fd, queue);
    if (err) {
        fprintf(stderr, "cannot bind to queue %u: %s\n", queue, strerror(-err));
        return 1;
    }

    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;

        if (n < 0) {
            if (errno == EINTR || errno == ENOBUFS)     /* ENOBUFS: we were too slow, packets were lost */
                continue;
            perror("recv");
            return 1;
        }
        /* NLMSG_NEXT subtracts the *aligned* message length. A message whose
         * length is not a multiple of 4 (an odd-sized packet) can take the
         * remainder below zero, so keep it signed and test it. */
        for (int left = (int)n; left >= (int)sizeof(*nlh) && NLMSG_OK(nlh, (unsigned)left);
             nlh = NLMSG_NEXT(nlh, left))
            handle_packet(fd, queue, nlh);
    }
}
