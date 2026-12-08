/* minivpn IFNAME ID LOCAL_PORT PEER_IP PEER_PORT KEYFILE
 *
 * Reference solution for lab 12.2: one end of a point-to-point VPN over UDP.
 * See the skeleton in labs/12-vpn/02-minivpn for the protocol description.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/if_tun.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "chapoly.h"

#define MSG_DATA 1
#define HDR_LEN 12
#define WINDOW 64
#define MAX_PACKET 65535

struct replay {
    uint64_t top;       /* highest counter accepted so far */
    uint64_t seen;      /* bit i set: counter top - i has been accepted */
};

static int tun_open(const char *name)
{
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);

    if (fd < 0) {
        perror("/dev/net/tun");
        return -1;
    }
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("TUNSETIFF");
        close(fd);
        return -1;
    }
    return fd;
}

static int read_key(const char *path, uint8_t key[CHAPOLY_KEY])
{
    FILE *f = fopen(path, "r");
    unsigned int byte;

    if (!f) {
        perror(path);
        return -1;
    }
    for (int i = 0; i < CHAPOLY_KEY; i++) {
        if (fscanf(f, "%2x", &byte) != 1) {
            fprintf(stderr, "%s: expected 64 hex digits\n", path);
            fclose(f);
            return -1;
        }
        key[i] = byte;
    }
    fclose(f);
    return 0;
}

static void put_header(uint8_t hdr[HDR_LEN], int sender, uint64_t counter)
{
    hdr[0] = MSG_DATA;
    hdr[1] = sender;
    hdr[2] = hdr[3] = 0;
    for (int i = 0; i < 8; i++)
        hdr[4 + i] = counter >> (56 - 8 * i);
}

static uint64_t get_counter(const uint8_t hdr[HDR_LEN])
{
    uint64_t counter = 0;

    for (int i = 0; i < 8; i++)
        counter = counter << 8 | hdr[4 + i];
    return counter;
}

/* Has this counter not been accepted before, and is it not too old to tell?
 * Records it if so. Only for counters of packets that have been authenticated. */
static int replay_ok(struct replay *w, uint64_t counter)
{
    uint64_t back;

    if (counter > w->top) {
        uint64_t shift = counter - w->top;

        /* Shifting a 64-bit value by 64 or more is undefined in C (and on
         * x86 the CPU uses only the low six bits of the count). */
        w->seen = shift < WINDOW ? w->seen << shift | 1 : 1;
        w->top = counter;
        return 1;
    }
    back = w->top - counter;
    if (back >= WINDOW || (w->seen >> back & 1))
        return 0;
    w->seen |= 1ULL << back;
    return 1;
}

static size_t seal_packet(uint8_t *out, const uint8_t key[CHAPOLY_KEY], int id, uint64_t counter,
                          const uint8_t *packet, size_t len)
{
    put_header(out, id, counter);
    chapoly_seal(out + HDR_LEN, key, out, out, HDR_LEN, packet, len);
    return HDR_LEN + len + CHAPOLY_TAG;
}

static int open_packet(uint8_t *out, const uint8_t key[CHAPOLY_KEY], int id, struct replay *w,
                       const uint8_t *dgram, size_t len, const char **why)
{
    if (len < HDR_LEN + CHAPOLY_TAG)
        return *why = "too short", -1;
    if (dgram[0] != MSG_DATA || dgram[2] || dgram[3])
        return *why = "not a data message", -1;
    if (dgram[1] != (id ^ 1))
        return *why = "wrong sender ID", -1;
    if (chapoly_open(out, key, dgram, dgram, HDR_LEN, dgram + HDR_LEN, len - HDR_LEN) < 0)
        return *why = "bad tag", -1;
    /* Only now is the counter known to come from the peer. */
    if (!replay_ok(w, get_counter(dgram)))
        return *why = "replayed or too old", -1;
    return (int)(len - HDR_LEN - CHAPOLY_TAG);
}

static int run(int tun, int sock, int id, const uint8_t key[CHAPOLY_KEY], const struct sockaddr_in *peer)
{
    static uint8_t packet[MAX_PACKET + 1], dgram[MAX_PACKET + HDR_LEN + CHAPOLY_TAG + 1];
    struct pollfd fds[2] = { { .fd = tun, .events = POLLIN }, { .fd = sock, .events = POLLIN } };
    struct replay window = { 0, 0 };
    uint64_t counter = 0;

    for (;;) {
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            return 1;
        }
        if (fds[0].revents & POLLIN) {
            ssize_t n = read(tun, packet, MAX_PACKET);

            if (n < 0 && errno != EINTR && errno != EAGAIN) {
                perror("read tun");
                return 1;
            }
            if (n > 0) {
                size_t len = seal_packet(dgram, key, id, ++counter, packet, (size_t)n);

                if (sendto(sock, dgram, len, 0, (const struct sockaddr *)peer, sizeof(*peer)) < 0)
                    fprintf(stderr, "sendto: %s\n", strerror(errno));
            }
        } else if (fds[0].revents) {
            fprintf(stderr, "the tun device went away\n");
            return 1;
        }
        if (fds[1].revents & POLLIN) {
            struct sockaddr_in from;
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(sock, dgram, sizeof(dgram), 0, (struct sockaddr *)&from, &fromlen);
            const char *why = "";
            int len;

            if (n < 0)
                continue;       /* for instance ECONNREFUSED from an earlier send */
            len = open_packet(packet, key, id, &window, dgram, (size_t)n, &why);
            if (len < 0) {
                fprintf(stderr, "drop from %s: %s\n", inet_ntoa(from.sin_addr), why);
                continue;
            }
            if (len > 0 && write(tun, packet, (size_t)len) < 0)
                fprintf(stderr, "write tun: %s\n", strerror(errno));
        }
    }
}

int main(int argc, char **argv)
{
    struct sockaddr_in local = { .sin_family = AF_INET }, peer = { .sin_family = AF_INET };
    uint8_t key[CHAPOLY_KEY];
    int tun, sock, id;

    if (argc != 7 || (strcmp(argv[2], "0") && strcmp(argv[2], "1")) ||
        inet_pton(AF_INET, argv[4], &peer.sin_addr) != 1) {
        fprintf(stderr, "usage: %s IFNAME ID LOCAL_PORT PEER_IP PEER_PORT KEYFILE   (ID is 0 or 1)\n", argv[0]);
        return 2;
    }
    id = atoi(argv[2]);
    local.sin_port = htons(atoi(argv[3]));
    peer.sin_port = htons(atoi(argv[5]));
    if (chapoly_selftest() < 0) {
        fprintf(stderr, "chapoly.h does not reproduce its test vector\n");
        return 1;
    }
    if (read_key(argv[6], key) < 0)
        return 1;
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0 || bind(sock, (struct sockaddr *)&local, sizeof(local)) < 0) {
        perror("UDP socket");
        return 1;
    }
    tun = tun_open(argv[1]);
    if (tun < 0)
        return 1;
    return run(tun, sock, id, key, &peer);
}
