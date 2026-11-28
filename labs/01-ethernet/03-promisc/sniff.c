/*
 * sniff - lab 1.3: your lab 1.2 sniffer plus a promiscuous-mode option.
 *
 *   sniff [-p] IFACE
 *
 * Replace this stub with your own sniffer:
 *
 *   cp ../02-sniffer/sniff.c .
 *
 * then add:
 *
 *   -p   enable promiscuous mode on IFACE before the receive loop, using
 *        setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, ...) with a
 *        struct packet_mreq whose mr_type is PACKET_MR_PROMISC.
 *
 * Without -p the program must behave exactly as in lab 1.2. Do not touch the
 * interface flags (SIOCSIFFLAGS); the lesson explains why.
 */
#include <stdio.h>

int main(void)
{
    fprintf(stderr, "sniff: not implemented (copy your lab 1.2 sniff.c here, then add -p)\n");
    return 1;
}
