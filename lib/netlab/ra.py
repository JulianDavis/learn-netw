#!/usr/bin/env python3
"""Send IPv6 Router Advertisements on one interface: a minimal radvd.

Run inside a namespace:  ip netns exec r1 python3 ra.py eth0 2001:db8:4:5::/64 [interval]

Advertises itself as a default router and `prefix` as on-link and usable for
SLAAC (the L and A flags), every `interval` seconds and at once in answer to a
Router Solicitation. The kernel fills in the ICMPv6 checksum on a raw ICMPv6
socket, and picks the interface's link-local address as the source because
the destination is link-local multicast.
"""
import ipaddress
import select
import socket
import struct
import sys
import time

ND_ROUTER_SOLICIT = 133
ND_ROUTER_ADVERT = 134
ALL_NODES = "ff02::1"
ALL_ROUTERS = "ff02::2"


def build_ra(mac, mtu, prefix, router_lifetime=1800, valid=86400, preferred=14400):
    # type, code, checksum (kernel), cur hop limit, M/O flags, router lifetime,
    # reachable time, retrans timer
    ra = struct.pack("!BBHBBHII", ND_ROUTER_ADVERT, 0, 0, 64, 0, router_lifetime, 0, 0)
    # option 1: source link-layer address. Length is in units of 8 bytes.
    ra += struct.pack("!BB6s", 1, 1, mac)
    # option 5: MTU
    ra += struct.pack("!BBHI", 5, 1, 0, mtu)
    # option 3: prefix information. 0xC0 = on-link (L) + autonomous (A).
    ra += struct.pack("!BBBBIII16s", 3, 4, prefix.prefixlen, 0xC0, valid, preferred, 0,
                      prefix.network_address.packed)
    return ra


def main():
    ifname = sys.argv[1]
    prefix = ipaddress.ip_network(sys.argv[2])
    interval = float(sys.argv[3]) if len(sys.argv) > 3 else 4.0
    ifindex = socket.if_nametoindex(ifname)
    with open(f"/sys/class/net/{ifname}/address") as f:
        mac = bytes.fromhex(f.read().strip().replace(":", ""))
    with open(f"/sys/class/net/{ifname}/mtu") as f:
        mtu = int(f.read())

    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode() + b"\0")
    # Receivers drop any neighbour discovery message whose hop limit is not 255:
    # that proves it was not forwarded by a router.
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    mreq = socket.inet_pton(socket.AF_INET6, ALL_ROUTERS) + struct.pack("@I", ifindex)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)

    ra = build_ra(mac, mtu, prefix)
    next_ra = 0.0
    while True:
        now = time.monotonic()
        if now >= next_ra:
            try:
                s.sendto(ra, (ALL_NODES, 0, 0, ifindex))
                print(f"RA sent on {ifname} for {prefix}", flush=True)
                next_ra = now + interval
            except OSError as e:
                # No usable link-local source yet (still tentative): try again shortly.
                print(f"send failed: {e}", flush=True)
                next_ra = now + 0.3
        ready, _, _ = select.select([s], [], [], max(0.0, next_ra - time.monotonic()))
        if ready:
            data, addr = s.recvfrom(1500)
            if data and data[0] == ND_ROUTER_SOLICIT:
                print(f"RS from {addr[0]}", flush=True)
                next_ra = min(next_ra, time.monotonic() + 0.1)


if __name__ == "__main__":
    sys.exit(main())
