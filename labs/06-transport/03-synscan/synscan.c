/* synscan DST_IP FIRST_PORT LAST_PORT
 *
 * The interface `netlab check` expects of this program:
 *
 *   - one line on stdout for every port from FIRST_PORT to LAST_PORT, in
 *     ascending order:
 *
 *         PORT open
 *         PORT closed
 *         PORT filtered
 *
 *   - exit status 0 after a completed scan, within 5 seconds for the lab's
 *     24 ports;
 *   - on the wire: for each port at least one and at most three segments
 *     with only the SYN flag set and a correct TCP checksum, and no segment
 *     from this host that completes a handshake.
 *
 * This file is only the frame: it reads the command line and knows the
 * output format. The program itself is yours to write, and unlike the other
 * C labs this one comes without a reference solution (see the lesson).
 * Everything it needs was built in earlier labs: raw sockets and IP headers
 * in lab 4.2, the pseudo-header checksum in lab 6.1.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>

enum state { FILTERED, OPEN, CLOSED };

static const char *const state_name[] = { "filtered", "open", "closed" };

/* Print the result for one port in the format the checks read. */
static void report(int port, enum state st)
{
    printf("%d %s\n", port, state_name[st]);
}

int main(int argc, char **argv)
{
    struct in_addr dst;
    int first, last;

    if (argc != 4) {
        fprintf(stderr, "usage: %s DST_IP FIRST_PORT LAST_PORT\n", argv[0]);
        return 2;
    }
    first = atoi(argv[2]);
    last = atoi(argv[3]);
    if (inet_pton(AF_INET, argv[1], &dst) != 1 ||
        first < 1 || last > 65535 || first > last) {
        fprintf(stderr, "%s: bad address or port range\n", argv[0]);
        return 2;
    }

    (void)report;
    fprintf(stderr, "%s: not implemented\n", argv[0]);
    return 1;
}
