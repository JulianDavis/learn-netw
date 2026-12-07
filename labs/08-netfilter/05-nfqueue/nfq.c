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
 * socket, defined in <linux/netfilter/nfnetlink_queue.h>. No library. Read
 * that header: every structure and constant named below is in it.
 *
 * The netlink plumbing (building a message, waiting for an acknowledgement,
 * the receive loop) is done. Implement the four TODO functions.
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

/* Start a message of the queue subsystem. `type` is NFQNL_MSG_CONFIG or
 * NFQNL_MSG_VERDICT; `flags` is 0 or NLM_F_ACK. */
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

/* Append one attribute. */
static void msg_attr(struct msg *m, int type, const void *data, size_t len)
{
    struct nlattr *a = (struct nlattr *)(m->raw + NLMSG_ALIGN(m->nlh.nlmsg_len));

    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + len;
    memcpy((uint8_t *)a + NLA_HDRLEN, data, len);
    memset((uint8_t *)a + a->nla_len, 0, NLA_ALIGN(a->nla_len) - a->nla_len);
    m->nlh.nlmsg_len = NLMSG_ALIGN(m->nlh.nlmsg_len) + NLA_ALIGN(a->nla_len);
}

/* Send a request that carries NLM_F_ACK and return the kernel's answer:
 * 0, or a negative errno. */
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

/* TODO 1: bind this socket to the queue and ask for whole packets. Return 0,
 * or the negative errno msg_send_ack() gave.
 *
 * Two NFQNL_MSG_CONFIG messages, each with NLM_F_ACK and one attribute:
 *
 *   - NFQA_CFG_CMD, a struct nfqnl_msg_config_cmd: command
 *     NFQNL_CFG_CMD_BIND, pf = htons(AF_INET).
 *   - NFQA_CFG_PARAMS, a struct nfqnl_msg_config_params: copy_mode
 *     NFQNL_COPY_PACKET, copy_range = htonl(0xffff). Without it the kernel
 *     sends no packet bytes at all, only metadata.
 *
 * msg_init(), msg_attr(), msg_send_ack() do the work. A struct msg is 70 kB:
 * make it static, not a local on the stack of every call.
 */
static int queue_bind(int fd, unsigned queue)
{
    (void)fd; (void)queue; (void)msg_init; (void)msg_attr; (void)msg_send_ack;
    return -ENOSYS;
}

/* TODO 2: tell the kernel what to do with packet `id`: an NFQNL_MSG_VERDICT
 * message (no NLM_F_ACK: the kernel does not answer verdicts) with
 *
 *   - NFQA_VERDICT_HDR, a struct nfqnl_msg_verdict_hdr: verdict (NF_ACCEPT or
 *     NF_DROP) and id, both in network byte order;
 *   - and, only if pkt is not NULL, NFQA_PAYLOAD: len bytes that replace the
 *     packet's contents.
 *
 * Return 0, or -1 if send() fails.
 */
static int send_verdict(int fd, unsigned queue, uint32_t id, uint32_t verdict,
                        const uint8_t *pkt, size_t len)
{
    (void)fd; (void)queue; (void)id; (void)verdict; (void)pkt; (void)len;
    return -1;
}

/* TODO 3: look at one packet. pkt points at its IPv4 header and len bytes
 * arrived. Return NF_DROP or NF_ACCEPT; set *changed to 1 if you modified
 * the bytes (the caller then sends them back with the verdict).
 *
 *   - Not IPv4, not UDP, a fragment, or too short for what its own length
 *     fields claim: return NF_ACCEPT, print nothing. Check every length
 *     against len before using it: IHL, and the UDP length field.
 *   - UDP payload starts with "drop": NF_DROP.
 *   - UDP payload starts with "upper:": turn a-z into A-Z in the rest, then
 *     recompute the UDP checksum. It covers a 12-byte pseudo-header (source
 *     address, destination address, a zero byte, the protocol number 17, the
 *     UDP length) followed by the UDP header, with the checksum field taken
 *     as zero, and the payload. Odd lengths are padded with a zero byte for
 *     the sum. A computed checksum of 0 is transmitted as 0xffff.
 *   - Print the line described at the top: source, destination, payload
 *     length, and accept, drop or rewrite.
 */
static uint32_t decide(uint8_t *pkt, size_t len, int *changed)
{
    (void)pkt; (void)len;
    *changed = 0;
    return NF_ACCEPT;
}

/* TODO 4: handle one netlink message from the kernel.
 *
 *   - Ignore it unless nlmsg_type is (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET.
 *   - After the netlink header comes a struct nfgenmsg, then attributes
 *     (struct nlattr: nla_len, nla_type, then the value, padded to 4 bytes).
 *     Walk them, never past nlmsg_len. Mask the type with NLA_TYPE_MASK.
 *   - NFQA_PACKET_HDR is a struct nfqnl_msg_packet_hdr; its packet_id
 *     (network byte order) is what the verdict must name.
 *   - NFQA_PAYLOAD is the packet, from the IP header on.
 *   - decide(), then send_verdict(): with the payload if decide() changed
 *     it, with NULL otherwise.
 *
 * Every packet the kernel hands over must get a verdict, also the ones this
 * program is not interested in. A packet without one stays queued.
 */
static void handle_packet(int fd, unsigned queue, struct nlmsghdr *nlh)
{
    (void)fd; (void)queue; (void)nlh; (void)decide; (void)send_verdict;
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
