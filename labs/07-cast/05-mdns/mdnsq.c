/* mdnsq NAME TYPE
 *
 * Ask every device on the link one DNS question by multicast DNS and print
 * the answers. TYPE is A, PTR, SRV or TXT. The query goes to 224.0.0.251,
 * UDP port 5353, from an ordinary ephemeral port, which makes this a
 * "one-shot" querier: devices answer by unicast, straight to our socket.
 * Answers are collected for one second. One line per answer record:
 *
 *   cam-7f3a.local A 10.7.5.21
 *   _http._tcp.local PTR cam-7f3a._http._tcp.local
 *   cam-7f3a._http._tcp.local SRV 80 cam-7f3a.local
 *   cam-7f3a._http._tcp.local TXT model=IPC-220 fw=2.4.1
 *
 * Only records in the answer section, and only those of the type asked for,
 * are printed. A response that cannot be parsed to the end of its answer
 * section is ignored as a whole: nothing in it is printed.
 *
 * Exit status 0 if at least one record was printed, 1 if none, 2 for a
 * usage error.
 *
 * Everything this program reads off the network is written by someone else.
 * Every length and every offset in a response is a claim, to be checked
 * against the number of bytes that actually arrived before it is used.
 *
 * main(), the socket and print_record() are done. Implement the three TODO
 * functions. print_record() shows how read_name() is meant to be called.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define MDNS_GROUP "224.0.0.251"
#define MDNS_PORT  5353
#define WAIT_MS    1000
#define NAME_LEN   256      /* a name is at most 255 bytes on the wire */
#define MAX_JUMPS  32       /* compression pointers followed in one name */

enum { T_A = 1, T_PTR = 12, T_TXT = 16, T_SRV = 33 };

static long long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static unsigned rd16(const uint8_t *p)
{
    return (unsigned)p[0] << 8 | p[1];
}

/* What goes on a terminal: printable ASCII, anything else as '?'. */
static char printable(uint8_t ch)
{
    return ch > 0x20 && ch < 0x7f ? (char)ch : '?';
}

/* TODO 1: write a query for (name, qtype, class IN) into buf. Return its
 * length, or -1 if the name cannot be encoded or does not fit in cap bytes.
 *
 *   Header, 12 bytes, six 16-bit big-endian fields: ID 0, flags 0 (a standard
 *   query), QDCOUNT 1, ANCOUNT 0, NSCOUNT 0, ARCOUNT 0.
 *
 *   QNAME: every label of the name as one length byte followed by that many
 *   bytes, then a zero byte for the root. "cam.local" becomes
 *   3 'c' 'a' 'm' 5 'l' 'o' 'c' 'a' 'l' 0. A label is 1 to 63 bytes long.
 *
 *   Then QTYPE and QCLASS (1 for IN), 16 bits each, big-endian.
 */
static int build_query(uint8_t *buf, size_t cap, const char *name, int qtype)
{
    (void)buf; (void)cap; (void)name; (void)qtype;
    return -1;
}

/* TODO 2: decode the name that starts at msg[off] into out, as dotted text
 * without a trailing dot ("cam-7f3a.local"). Return the offset of the byte
 * that follows the name in the place where it started, or -1 if the name is
 * malformed or does not fit in cap bytes.
 *
 * At each step the byte at the current offset is one of:
 *
 *   0                  the end of the name.
 *   1 to 63            a label of that many bytes follows. Append it to out
 *                      (through printable(), with a '.' between labels).
 *   top two bits 11    a compression pointer: the low 6 bits and the next
 *                      byte are a 14-bit offset from the start of the
 *                      message where the rest of the name is to be read.
 *   top bits 01 or 10  not valid.
 *
 * The return value is where the caller continues parsing: for a name
 * without a pointer, the byte after the terminating 0; otherwise the byte
 * after the first pointer, wherever the pointers led.
 *
 * msg has len bytes and not one more. A label can claim to be longer than
 * what is left; a pointer can point past the end, at itself, or at a pointer
 * that points back. None of this may read outside msg or loop forever:
 * follow at most MAX_JUMPS pointers per name.
 */
static int read_name(const uint8_t *msg, size_t len, size_t off, char *out, size_t cap)
{
    (void)msg; (void)len; (void)off; (void)out; (void)cap; (void)printable;
    return -1;
}

/* Print one record if it is of type qtype. Its RDATA is the rdlen bytes at
 * msg[rd], already known to lie inside the message. Returns 1 if a line was
 * printed, 0 if the record is of another type, -1 if its RDATA is malformed. */
static int print_record(FILE *out, const uint8_t *msg, size_t len, const char *owner,
                        int type, size_t rd, size_t rdlen, int qtype)
{
    char name[NAME_LEN];
    int end;

    if (type != qtype)
        return 0;
    switch (type) {
    case T_A:
        if (rdlen != 4)
            return -1;
        fprintf(out, "%s A %u.%u.%u.%u\n", owner, msg[rd], msg[rd + 1], msg[rd + 2], msg[rd + 3]);
        return 1;
    case T_PTR:
        /* A name inside RDATA may point anywhere in the message, but the
         * name itself must end where RDATA ends. */
        end = read_name(msg, len, rd, name, sizeof(name));
        if (end < 0 || (size_t)end != rd + rdlen)
            return -1;
        fprintf(out, "%s PTR %s\n", owner, name);
        return 1;
    case T_SRV:
        /* priority, weight, port (16 bits each), then the target name */
        if (rdlen < 7)
            return -1;
        end = read_name(msg, len, rd + 6, name, sizeof(name));
        if (end < 0 || (size_t)end != rd + rdlen)
            return -1;
        fprintf(out, "%s SRV %u %s\n", owner, rd16(msg + rd + 4), name);
        return 1;
    case T_TXT:
        /* a sequence of strings, each a length byte and that many bytes */
        for (size_t p = rd; p < rd + rdlen; p += 1 + (size_t)msg[p])
            if (p + 1 + msg[p] > rd + rdlen)
                return -1;
        fprintf(out, "%s TXT", owner);
        for (size_t p = rd; p < rd + rdlen; p += 1 + (size_t)msg[p]) {
            fputc(' ', out);
            for (unsigned i = 0; i < msg[p]; i++)
                fputc(printable(msg[p + 1 + i]), out);
        }
        fputc('\n', out);
        return 1;
    }
    return 0;
}

/* TODO 3: walk one response and print its answer records of type qtype to
 * out, with print_record(). Return the number of lines printed, or -1 if the
 * message is not a response or is malformed anywhere up to the end of its
 * answer section. (main() throws away what a call that returns -1 printed.)
 *
 *   - At least 12 bytes, and the QR bit (the top bit of the flags, 0x80 of
 *     msg[2]) must be set: a response, not somebody's query.
 *   - QDCOUNT is at msg[4], ANCOUNT at msg[6] (rd16()).
 *   - Step over QDCOUNT questions: a name, then 4 bytes (QTYPE, QCLASS).
 *   - Then ANCOUNT records: a name, then 10 bytes: TYPE (16 bits), CLASS
 *     (16), TTL (32), RDLENGTH (16); then RDLENGTH bytes of RDATA. Check
 *     that the 10 bytes and the RDATA are inside the message before reading
 *     them, hand the record to print_record(), and continue after the RDATA.
 *   - Stop after the answer section. What follows it (authority and
 *     additional records) is not printed.
 */
static int parse_response(FILE *out, const uint8_t *msg, size_t len, int qtype)
{
    (void)out; (void)msg; (void)len; (void)qtype; (void)print_record;
    return -1;
}

static int type_number(const char *s)
{
    static const struct { const char *name; int type; } types[] = {
        { "A", T_A }, { "PTR", T_PTR }, { "SRV", T_SRV }, { "TXT", T_TXT },
    };

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        if (!strcasecmp(s, types[i].name))
            return types[i].type;
    return -1;
}

int main(int argc, char **argv)
{
    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(MDNS_PORT) };
    uint8_t query[512], buf[9000];
    long long deadline;
    int fd, qlen, qtype, total = 0;

    if (argc != 3 || (qtype = type_number(argv[2])) < 0) {
        fprintf(stderr, "usage: %s NAME A|PTR|SRV|TXT\n", argv[0]);
        return 2;
    }
    qlen = build_query(query, sizeof(query), argv[1], qtype);
    if (qlen < 0) {
        fprintf(stderr, "%s: cannot encode the name '%s'\n", argv[0], argv[1]);
        return 2;
    }
    inet_pton(AF_INET, MDNS_GROUP, &dst.sin_addr);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || sendto(fd, query, (size_t)qlen, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto");
        return 2;
    }

    deadline = now_ms() + WAIT_MS;
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        long long left = deadline - now_ms();
        char *text = NULL;
        size_t tlen = 0;
        ssize_t len;
        FILE *mem;
        int n;

        if (left <= 0 || poll(&pfd, 1, (int)left) <= 0)
            break;
        len = recv(fd, buf, sizeof(buf), 0);
        if (len < 0)
            continue;
        /* Collect the lines of one response in memory and print them only
         * if the whole response was sound. */
        mem = open_memstream(&text, &tlen);
        if (!mem)
            return 2;
        n = parse_response(mem, buf, (size_t)len, qtype);
        fclose(mem);
        if (n > 0) {
            fputs(text, stdout);
            total += n;
        }
        free(text);
    }
    close(fd);
    return total > 0 ? 0 : 1;
}
