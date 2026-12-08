/* dnsq SERVER NAME [TYPE]
 * dnsq -i ROOT NAME [TYPE]
 *
 * A DNS lookup tool. SERVER and ROOT are IPv4 addresses; TYPE is A (the
 * default), NS, CNAME, TXT or SOA.
 *
 * Without -i: send one query to SERVER with "recursion desired" set and
 * print everything in the response, a status line and then one line per
 * record with the section it came from:
 *
 *   status NOERROR rd ra
 *   answer www.corp.lab 300 A 10.14.30.80
 *
 * (the flags, in this order and only if set: aa tc rd ra). Exit status: 0
 * if the response has an answer section, 2 for NXDOMAIN, 3 for a response
 * without answers and without error (no such record, or a referral), 1 for
 * anything else, no response at all included.
 *
 * With -i: do what a recursive resolver does. Ask ROOT, without "recursion
 * desired", and follow the referrals from server to server until one of
 * them answers. Prints the answer only, CNAME records on the way included:
 *
 *   answer docs.corp.lab 300 CNAME files.shop.lab
 *   answer files.shop.lab 300 A 10.14.30.31
 *
 * and, on stderr, a line for each query sent. Exit status as above.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DNS_PORT 53

#define T_A     1
#define T_NS    2
#define T_CNAME 5
#define T_SOA   6
#define T_TXT   16

/* The 16 flag bits of the header, as one big-endian number. */
#define F_QR    0x8000      /* 1: response */
#define F_AA    0x0400      /* authoritative answer */
#define F_TC    0x0200      /* truncated: ask again over TCP */
#define F_RD    0x0100      /* recursion desired (set by the client) */
#define F_RA    0x0080      /* recursion available (set by the server) */
#define F_RCODE 0x000f

#define RCODE_NOERROR  0
#define RCODE_NXDOMAIN 3

#define NAME_LEN  256
#define MAX_RR    64
#define MAX_JUMPS 16

#define UDP_TRIES      2
#define UDP_TIMEOUT_MS 1500
#define TCP_TIMEOUT_S  3

/* Limits for -i. */
#define MAX_QUERIES 32      /* queries sent for one lookup, all told */
#define MAX_CNAMES  8       /* CNAME records followed */
#define MAX_DEPTH   3       /* name-server names resolved inside one another */

/* Exit statuses. */
#define EX_ANSWER   0
#define EX_FAIL     1
#define EX_NXDOMAIN 2
#define EX_NODATA   3

enum { S_ANSWER, S_AUTHORITY, S_ADDITIONAL };

struct rr {
    int section;                /* S_ANSWER, S_AUTHORITY or S_ADDITIONAL */
    char name[NAME_LEN];        /* owner, dotted, no trailing dot; "" is the root */
    int type;
    uint32_t ttl;
    char data[512];             /* RDATA as text: an address, a name, ... */
};

struct msg {
    int rcode, aa, tc, rd, ra;
    int n;
    struct rr rr[MAX_RR];
};

static int queries;             /* sent so far by resolve() */

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)rd16(p) << 16 | rd16(p + 2); }

static long long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static char printable(uint8_t ch)
{
    return ch > 0x20 && ch < 0x7f ? (char)ch : '?';
}

/* Decode the name at msg[off] into out, following compression pointers.
 * Returns the offset after the name where it started, or -1. This is the
 * function you wrote in lab 7.5. */
static int read_name(const uint8_t *msg, size_t len, size_t off, char *out, size_t cap)
{
    size_t o = 0;
    int end = -1, jumps = 0;

    for (;;) {
        uint8_t n;

        if (off >= len)
            return -1;
        n = msg[off];
        if (n == 0) {
            if (end < 0)
                end = (int)off + 1;
            break;
        }
        if ((n & 0xc0) == 0xc0) {
            if (off + 1 >= len || ++jumps > MAX_JUMPS)
                return -1;
            if (end < 0)
                end = (int)off + 2;
            off = (size_t)(n & 0x3f) << 8 | msg[off + 1];
            continue;
        }
        if (n & 0xc0)
            return -1;
        if (off + 1 + n > len || o + n + 2 > cap)
            return -1;
        if (o)
            out[o++] = '.';
        for (unsigned i = 0; i < n; i++)
            out[o++] = printable(msg[off + 1 + i]);
        off += 1u + n;
    }
    if (o >= cap)
        return -1;
    out[o] = 0;
    return end;
}

static const char *type_name(int type)
{
    static char buf[16];

    switch (type) {
    case T_A:     return "A";
    case T_NS:    return "NS";
    case T_CNAME: return "CNAME";
    case T_SOA:   return "SOA";
    case T_TXT:   return "TXT";
    }
    snprintf(buf, sizeof(buf), "TYPE%d", type);
    return buf;
}

static int type_number(const char *s)
{
    static const int types[] = { T_A, T_NS, T_CNAME, T_SOA, T_TXT };

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        if (!strcasecmp(s, type_name(types[i])))
            return types[i];
    return -1;
}

/* RDATA (rdlen bytes at msg[rd], known to lie inside the message) as text. */
static int rr_text(const uint8_t *msg, size_t len, int type, size_t rd, size_t rdlen,
                   char *out, size_t cap)
{
    char a[NAME_LEN], b[NAME_LEN];
    size_t o = 0;
    int end;

    switch (type) {
    case T_A:
        if (rdlen != 4)
            return -1;
        snprintf(out, cap, "%u.%u.%u.%u", msg[rd], msg[rd + 1], msg[rd + 2], msg[rd + 3]);
        return 0;
    case T_NS:
    case T_CNAME:
        end = read_name(msg, len, rd, a, sizeof(a));
        if (end < 0 || (size_t)end != rd + rdlen)
            return -1;
        snprintf(out, cap, "%s", a[0] ? a : ".");
        return 0;
    case T_SOA:                 /* MNAME, RNAME, then five 32-bit numbers */
        end = read_name(msg, len, rd, a, sizeof(a));
        if (end < 0)
            return -1;
        end = read_name(msg, len, (size_t)end, b, sizeof(b));
        if (end < 0 || (size_t)end + 20 != rd + rdlen)
            return -1;
        snprintf(out, cap, "%.200s %.200s %u", a, b, rd32(msg + end));
        return 0;
    case T_TXT:                 /* strings, each a length byte and that many bytes */
        for (size_t p = rd; p < rd + rdlen; p += 1u + msg[p])
            if (p + 1 + msg[p] > rd + rdlen)
                return -1;
        for (size_t p = rd; p < rd + rdlen; p += 1u + msg[p]) {
            if (o && o + 1 < cap)
                out[o++] = ' ';
            for (unsigned i = 0; i < msg[p] && o + 1 < cap; i++)
                out[o++] = printable(msg[p + 1 + i]);
        }
        out[o] = 0;
        return 0;
    }
    for (size_t i = 0; i < rdlen && o + 3 < cap; i++)
        o += (size_t)snprintf(out + o, cap - o, "%02x", msg[rd + i]);
    out[o] = 0;
    return 0;
}

/* Decode a whole message: flags, and the records of all three sections.
 * Returns 0, or -1 if it is malformed. */
static int parse_message(const uint8_t *m, size_t len, struct msg *out)
{
    char name[NAME_LEN];
    unsigned flags, counts[4];
    int off = 12;

    if (len < 12)
        return -1;
    flags = rd16(m + 2);
    out->rcode = flags & F_RCODE;
    out->aa = !!(flags & F_AA);
    out->tc = !!(flags & F_TC);
    out->rd = !!(flags & F_RD);
    out->ra = !!(flags & F_RA);
    out->n = 0;
    for (int i = 0; i < 4; i++)
        counts[i] = rd16(m + 4 + 2 * i);

    for (unsigned i = 0; i < counts[0]; i++) {
        off = read_name(m, len, (size_t)off, name, sizeof(name));
        if (off < 0 || (size_t)off + 4 > len)
            return -1;
        off += 4;
    }
    for (int section = S_ANSWER; section <= S_ADDITIONAL; section++) {
        for (unsigned i = 0; i < counts[1 + section]; i++) {
            size_t rd, rdlen;
            int type;

            off = read_name(m, len, (size_t)off, name, sizeof(name));
            if (off < 0 || (size_t)off + 10 > len)
                return -1;
            type = rd16(m + off);
            rdlen = rd16(m + off + 8);
            rd = (size_t)off + 10;
            if (rd + rdlen > len)
                return -1;
            if (out->n < MAX_RR) {
                struct rr *r = &out->rr[out->n];

                r->section = section;
                r->type = type;
                r->ttl = rd32(m + off + 4);
                snprintf(r->name, sizeof(r->name), "%s", name);
                if (rr_text(m, len, type, rd, rdlen, r->data, sizeof(r->data)) < 0)
                    return -1;
                out->n++;
            }
            off = (int)(rd + rdlen);
        }
    }
    return 0;
}

/* Write a query for (name, qtype, class IN) into buf: the header with the
 * given ID, the RD flag if rd, one question. Returns its length or -1. */
static int build_query(uint8_t *buf, size_t cap, uint16_t id, int rd, const char *name, int qtype)
{
    size_t o = 12;

    if (cap < 12 + strlen(name) + 2 + 4)
        return -1;
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)id;
    buf[2] = rd ? F_RD >> 8 : 0;
    buf[5] = 1;                                     /* QDCOUNT */
    while (*name) {
        size_t n = strcspn(name, ".");

        if (n == 0 || n > 63)
            return -1;
        buf[o++] = (uint8_t)n;
        memcpy(buf + o, name, n);
        o += n;
        name += n;
        if (*name == '.')
            name++;
    }
    buf[o++] = 0;
    buf[o++] = (uint8_t)(qtype >> 8);
    buf[o++] = (uint8_t)qtype;
    buf[o++] = 0;
    buf[o++] = 1;                                   /* class IN */
    return (int)o;
}

/* Is r the response to the query q? */
static int is_answer(const uint8_t *q, size_t qlen, const uint8_t *r, size_t rlen)
{
    if (rlen < qlen || qlen < 12)
        return 0;
    if (r[0] != q[0] || r[1] != q[1])               /* the ID we chose */
        return 0;
    if (!(r[2] & 0x80))                             /* QR: a response, not a query */
        return 0;
    if (rd16(r + 4) != 1)                           /* one question ... */
        return 0;
    return memcmp(r + 12, q + 12, qlen - 12) == 0;  /* ... and it is ours, byte for byte */
}

/* Send q to server over UDP and wait for its response. Returns the length
 * of the response in resp, or -1. */
static int udp_exchange(struct in_addr server, const uint8_t *q, size_t qlen, uint8_t *resp, size_t cap)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(DNS_PORT), .sin_addr = server };
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int result = -1;

    if (fd < 0)
        return -1;
    /* connect() on a UDP socket sends nothing. It makes the kernel drop
     * datagrams from any other address or port, and report an ICMP error
     * about our datagram as an error from send() or recv(). */
    if (connect(fd, (struct sockaddr *)&to, sizeof(to)) < 0)
        goto out;
    for (int try = 0; try < UDP_TRIES && result < 0; try++) {
        long long deadline = now_ms() + UDP_TIMEOUT_MS;

        if (send(fd, q, qlen, 0) < 0)
            goto out;
        for (;;) {
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            long long left = deadline - now_ms();
            ssize_t n;

            if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
                break;
            n = recv(fd, resp, cap, 0);
            if (n < 0)
                goto out;                           /* ECONNREFUSED: nothing listens there */
            if (is_answer(q, qlen, resp, (size_t)n)) {
                result = (int)n;
                break;
            }
        }
    }
out:
    close(fd);
    return result;
}

static int read_full(int fd, uint8_t *buf, size_t n)
{
    size_t got = 0;

    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);

        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

/* The same exchange over TCP, where every message is preceded by its
 * length as a 16-bit big-endian number. */
static int tcp_exchange(struct in_addr server, const uint8_t *q, size_t qlen, uint8_t *resp, size_t cap)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(DNS_PORT), .sin_addr = server };
    struct timeval tv = { .tv_sec = TCP_TIMEOUT_S };
    uint8_t out[2 + 512], head[2];
    int fd, result = -1;
    size_t len;

    if (qlen > 512)
        return -1;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&to, sizeof(to)) < 0)
        goto out;
    /* Prefix and message in one send(): one segment, not two. */
    out[0] = (uint8_t)(qlen >> 8);
    out[1] = (uint8_t)qlen;
    memcpy(out + 2, q, qlen);
    if (send(fd, out, qlen + 2, 0) != (ssize_t)(qlen + 2))
        goto out;
    if (read_full(fd, head, 2) < 0)
        goto out;
    len = rd16(head);
    if (len > cap || read_full(fd, resp, len) < 0)
        goto out;
    if (is_answer(q, qlen, resp, len))
        result = (int)len;
out:
    close(fd);
    return result;
}

/* One question to one server: a query with a random ID, over UDP and then,
 * if the response comes back truncated, over TCP. Returns 0 with the
 * response decoded into *out, or -1. */
static int ask(struct in_addr server, const char *name, int qtype, int rd, struct msg *out)
{
    static uint8_t resp[65535];
    uint8_t q[512];
    uint16_t id;
    int qlen, n;

    /* The ID is all that tells our server's answer from one somebody made
     * up, so it must not be guessable: not a counter, not rand(). */
    if (getrandom(&id, sizeof(id), 0) != sizeof(id))
        return -1;
    qlen = build_query(q, sizeof(q), id, rd, name, qtype);
    if (qlen < 0)
        return -1;
    n = udp_exchange(server, q, (size_t)qlen, resp, sizeof(resp));
    if (n >= 3 && resp[2] & (F_TC >> 8))
        n = tcp_exchange(server, q, (size_t)qlen, resp, sizeof(resp));
    if (n < 0)
        return -1;
    return parse_message(resp, (size_t)n, out);
}

/* Is name equal to zone or inside it? ("" is the root: everything is.) */
static int in_zone(const char *name, const char *zone)
{
    size_t n = strlen(name), z = strlen(zone);

    if (z == 0)
        return 1;
    if (n < z || strcasecmp(name + n - z, zone) != 0)
        return 0;
    return n == z || name[n - z - 1] == '.';
}

static int append(struct msg *res, const struct rr *r)
{
    if (res->n >= MAX_RR)
        return -1;
    res->rr[res->n] = *r;
    res->rr[res->n++].section = S_ANSWER;
    return 0;
}

/* Resolve (name, qtype) by iteration, starting at the server `root`.
 * Appends the records of the answer to *res, CNAME records followed on the
 * way included. Returns EX_ANSWER, EX_NXDOMAIN, EX_NODATA or EX_FAIL. */
static int resolve(struct in_addr root, const char *name, int qtype, int depth, struct msg *res)
{
    struct msg *m = malloc(sizeof(*m));
    struct in_addr server = root;
    char cur[NAME_LEN];
    int cnames = 0, rc = EX_FAIL;

    if (!m)
        return EX_FAIL;
    snprintf(cur, sizeof(cur), "%s", name);

    for (;;) {
        const struct rr *ns = NULL;
        int found = 0, followed = 0;

        if (++queries > MAX_QUERIES)
            break;
        fprintf(stderr, "ask %s for %s %s\n", inet_ntoa(server), cur, type_name(qtype));
        if (ask(server, cur, qtype, 0, m) < 0)
            break;
        if (m->rcode == RCODE_NXDOMAIN) {
            rc = EX_NXDOMAIN;
            break;
        }
        if (m->rcode != RCODE_NOERROR)
            break;

        /* 1. The answer section: records of the type asked for, or a CNAME
         * that says the name is an alias. A server puts what it knows about
         * the alias's target in the same response, so look again. */
        for (;;) {
            const struct rr *alias = NULL;

            for (int i = 0; i < m->n; i++) {
                const struct rr *r = &m->rr[i];

                if (r->section != S_ANSWER || strcasecmp(r->name, cur) != 0)
                    continue;
                if (r->type == qtype) {
                    append(res, r);
                    found++;
                } else if (r->type == T_CNAME && !alias) {
                    alias = r;
                }
            }
            if (found || !alias)
                break;
            if (++cnames > MAX_CNAMES)
                goto out;
            append(res, alias);
            snprintf(cur, sizeof(cur), "%s", alias->data);
            followed = 1;
        }
        if (found) {
            rc = EX_ANSWER;
            break;
        }
        if (followed) {
            server = root;              /* the target may live anywhere: start over */
            continue;
        }

        /* 2. No answer. A referral names the servers of a zone closer to
         * the name, in NS records in the authority section. */
        for (int i = 0; i < m->n && !ns; i++)
            if (m->rr[i].section == S_AUTHORITY && m->rr[i].type == T_NS && in_zone(cur, m->rr[i].name))
                ns = &m->rr[i];
        if (!ns) {
            rc = EX_NODATA;             /* the name exists, a record of this type does not */
            break;
        }

        /* 3. The address of one of those servers: glue from the additional
         * section if there is any ... */
        found = 0;
        for (int i = 0; i < m->n && !found; i++) {
            const struct rr *n = &m->rr[i];

            if (n->section != S_AUTHORITY || n->type != T_NS || !in_zone(cur, n->name))
                continue;
            for (int j = 0; j < m->n && !found; j++) {
                const struct rr *g = &m->rr[j];

                if (g->section == S_ADDITIONAL && g->type == T_A && !strcasecmp(g->name, n->data))
                    found = inet_aton(g->data, &server);
            }
        }
        if (found)
            continue;

        /* ... and otherwise by resolving the server's name, from the root. */
        {
            struct msg *sub = calloc(1, sizeof(*sub));
            int ok = 0;

            if (sub && depth < MAX_DEPTH &&
                resolve(root, ns->data, T_A, depth + 1, sub) == EX_ANSWER)
                for (int i = 0; i < sub->n && !ok; i++)
                    if (sub->rr[i].type == T_A)
                        ok = inet_aton(sub->rr[i].data, &server);
            free(sub);
            if (!ok)
                break;
        }
    }
out:
    free(m);
    return rc;
}

static void print_rr(const struct rr *r)
{
    static const char *const sections[] = { "answer", "authority", "additional" };

    printf("%s %s %u %s %s\n", sections[r->section], r->name[0] ? r->name : ".",
           r->ttl, type_name(r->type), r->data);
}

int main(int argc, char **argv)
{
    static const char *const rcodes[] = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED" };
    static struct msg m;
    struct in_addr server;
    int iterate = argc > 1 && !strcmp(argv[1], "-i");
    int qtype = T_A, answers = 0, rc;

    argv += iterate;
    argc -= iterate;
    if (argc < 3 || argc > 4 || !inet_aton(argv[1], &server) ||
        (argc == 4 && (qtype = type_number(argv[3])) < 0)) {
        fprintf(stderr, "usage: dnsq [-i] SERVER NAME [A|NS|CNAME|TXT|SOA]\n");
        return EX_FAIL;
    }

    if (iterate) {
        rc = resolve(server, argv[2], qtype, 0, &m);
        if (rc == EX_ANSWER)
            for (int i = 0; i < m.n; i++)
                print_rr(&m.rr[i]);
        return rc;
    }

    if (ask(server, argv[2], qtype, 1, &m) < 0) {
        fprintf(stderr, "dnsq: no usable response from %s\n", argv[1]);
        return EX_FAIL;
    }
    if (m.rcode < (int)(sizeof(rcodes) / sizeof(rcodes[0])))
        printf("status %s", rcodes[m.rcode]);
    else
        printf("status RCODE%d", m.rcode);
    printf("%s%s%s%s\n", m.aa ? " aa" : "", m.tc ? " tc" : "", m.rd ? " rd" : "", m.ra ? " ra" : "");
    for (int i = 0; i < m.n; i++) {
        print_rr(&m.rr[i]);
        answers += m.rr[i].section == S_ANSWER;
    }
    if (m.rcode == RCODE_NXDOMAIN)
        return EX_NXDOMAIN;
    if (m.rcode != RCODE_NOERROR)
        return EX_FAIL;
    return answers ? EX_ANSWER : EX_NODATA;
}
