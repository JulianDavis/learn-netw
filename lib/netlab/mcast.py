#!/usr/bin/env python3
"""Multicast sender and receiver for labs.

    mcast.py send IFACE GROUP PORT [TTL] [COUNT] [TEXT] [INTERVAL]
        Send COUNT datagrams (default 1; 0 means until killed) to GROUP:PORT
        out of IFACE, INTERVAL seconds apart (default 0.2), with the given
        IP TTL (default 1). The payload is TEXT (default "tick") followed by
        a space and a sequence number.

    mcast.py recv IFACE GROUP PORT
        Join GROUP on IFACE and print "SOURCE PAYLOAD" for every datagram
        that arrives for GROUP:PORT, until killed.

The interface is always named, so neither command depends on the routing
table having an entry for multicast addresses.
"""
import socket
import struct
import sys
import time


def mreqn(group, ifname):
    """struct ip_mreqn: group address, local address (unused), interface index."""
    return struct.pack("4s4si", socket.inet_aton(group), bytes(4), socket.if_nametoindex(ifname))


def send(ifname, group, port, ttl=1, count=1, text="tick", interval=0.2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, mreqn("0.0.0.0", ifname))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
    i = 0
    while count == 0 or i < count:
        try:
            s.sendto(f"{text} {i}".encode(), (group, port))
        except OSError as e:
            if count:
                sys.exit(f"send: {e}")
        i += 1
        if count == 0 or i < count:
            time.sleep(interval)


def recv(ifname, group, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((group, port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreqn(group, ifname))
    print(f"joined {group} on {ifname}", flush=True)
    while True:
        data, peer = s.recvfrom(65535)
        print(peer[0], data.decode(errors="replace"), flush=True)


def main():
    a = sys.argv[1:]
    if len(a) >= 4 and a[0] == "send":
        return send(a[1], a[2], int(a[3]), int(a[4]) if len(a) > 4 else 1,
                    int(a[5]) if len(a) > 5 else 1, a[6] if len(a) > 6 else "tick",
                    float(a[7]) if len(a) > 7 else 0.2)
    if len(a) == 4 and a[0] == "recv":
        return recv(a[1], a[2], int(a[3]))
    sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
