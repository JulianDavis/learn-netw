/* minivpn IFNAME ID LOCAL_PORT PEER_IP PEER_PORT KEYFILE
 *
 * One end of a point-to-point VPN, in user space: IP packets that the kernel
 * routes into the TUN device IFNAME are encrypted and sent to the peer in UDP
 * datagrams; datagrams from the peer are verified, decrypted and handed to
 * the kernel as received packets. The other end in this lab is an independent
 * implementation (lib/netlab/vpnpeer.py), so every byte has to be right.
 *
 *   ID          0 or 1; the peer has the other one
 *   LOCAL_PORT  UDP port to bind (any local address)
 *   PEER_IP, PEER_PORT   where datagrams are sent
 *   KEYFILE     64 hex digits: the 32-byte key both ends share
 *
 * The protocol. One datagram carries one IP packet:
 *
 *    0                   1                   2                   3
 *    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *   |   type = 1    |   sender ID   |           zero                |
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *   |                                                               |
 *   +                  counter, 64 bits, big-endian                 +
 *   |                                                               |
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *   |   the IP packet, encrypted with ChaCha20-Poly1305 ...         |
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *   |   ... and the 16-byte authentication tag                      |
 *   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 *   - The counter is 1 in the first datagram a sender transmits and one more
 *     in each that follows.
 *   - The 12-byte header is the nonce of the cipher: (key, nonce) must never
 *     repeat, and it does not, because the two senders have different IDs
 *     and no sender uses a counter twice.
 *   - The header is also the associated data, so the tag covers it: nobody
 *     can change it without the receiver noticing.
 *
 * A receiver drops a datagram, silently or with a line on stderr, if
 *
 *   - it is too short to hold a header and a tag;
 *   - the type is not 1 or the zero bytes are not zero;
 *   - the sender ID is not the peer's (which rules out its own);
 *   - the tag does not verify;
 *   - its counter has been accepted before, or is 64 or more below the
 *     highest counter accepted so far.
 *
 * Whoever runs the program gives the device an address and brings it up:
 *
 *   ip addr add 10.12.20.1/24 dev tun0
 *   ip link set tun0 up
 *
 * Runs until killed.
 *
 * chapoly.h, tun_open(), read_key() and main() are done. Implement the five
 * TODOs.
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
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;        /* IP packets, no Ethernet header (lab 10.1) */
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

/* TODO 1: write the 12-byte header to hdr, and read the counter back out of
 * one. */
static void put_header(uint8_t hdr[HDR_LEN], int sender, uint64_t counter)
{
    (void)hdr; (void)sender; (void)counter;
}

static uint64_t get_counter(const uint8_t hdr[HDR_LEN])
{
    (void)hdr;
    return 0;
}

/* TODO 2: the anti-replay window. `counter` comes from a datagram whose tag
 * has been verified. Return 1 and record it if it is acceptable, 0 if not:
 *
 *   - above w->top: acceptable. It becomes the new top, and the bitmap
 *     moves with it.
 *   - 64 or more below w->top: too old to tell, not acceptable.
 *   - otherwise acceptable exactly once.
 *
 * Mind the shift counts: in C, shifting a 64-bit value by 64 or more is
 * undefined behaviour, and an x86 CPU would use only the low six bits of
 * the count.
 */
static int replay_ok(struct replay *w, uint64_t counter)
{
    (void)w; (void)counter;
    return 0;
}

/* TODO 3: build the datagram for one IP packet: the header for (id, counter),
 * then the ciphertext and tag from chapoly_seal(), with the header as nonce
 * and as associated data. Return the datagram's length. out is large enough. */
static size_t seal_packet(uint8_t *out, const uint8_t key[CHAPOLY_KEY], int id, uint64_t counter,
                          const uint8_t *packet, size_t len)
{
    (void)out; (void)key; (void)id; (void)counter; (void)packet; (void)len; (void)put_header;
    return 0;
}

/* TODO 4: dgram is a received datagram of len bytes; `id` is our own ID.
 * Apply the rules in the comment at the top, in that order, and if it passes
 * all of them write the IP packet to out and return its length. Return -1
 * otherwise.
 *
 * The order matters. A counter means nothing until the tag has verified:
 * a forged datagram must not be able to move the window.
 */
static int open_packet(uint8_t *out, const uint8_t key[CHAPOLY_KEY], int id, struct replay *w,
                       const uint8_t *dgram, size_t len)
{
    (void)out; (void)key; (void)id; (void)w; (void)dgram; (void)len; (void)get_counter; (void)replay_ok;
    return -1;
}

/* TODO 5: the forwarding loop. Wait for either descriptor to become readable
 * (poll() on both), then:
 *
 *   - tun readable: read() one IP packet, seal_packet() it with the next
 *     counter, sendto() the peer.
 *   - sock readable: recvfrom() one datagram, from whatever address it comes:
 *     what identifies the peer is the key, not the address. open_packet()
 *     it and write() the result to the tun.
 *
 * Keep one struct replay and one send counter for the life of the process.
 * Never stop because one packet was bad or one send failed. Return 1 on an
 * error that makes going on pointless.
 */
static int run(int tun, int sock, int id, const uint8_t key[CHAPOLY_KEY], const struct sockaddr_in *peer)
{
    (void)tun; (void)sock; (void)id; (void)key; (void)peer; (void)seal_packet; (void)open_packet;
    fprintf(stderr, "run: not implemented\n");
    return 1;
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
