#!/bin/bash
# Reference solution for lab 5.1. Run as root from the root namespace.
#
#   h1 --10.5.1.0/24-- r1 --10.5.12.0/30-- r2 --10.5.23.0/30-- r3 --10.5.3.0/24-- h2
#                                           |
#                                      10.5.2.0/24
#                                           h3

# A host drops packets that are not addressed to it. A router forwards them.
for r in r1 r2 r3; do
    ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=1
done

# Each router needs a route for every subnet it is not attached to, and that
# includes the links between the other routers.
ip -n r1 route add 10.5.2.0/24  via 10.5.12.2
ip -n r1 route add 10.5.3.0/24  via 10.5.12.2
ip -n r1 route add 10.5.23.0/30 via 10.5.12.2

ip -n r2 route add 10.5.1.0/24  via 10.5.12.1
ip -n r2 route add 10.5.3.0/24  via 10.5.23.2

ip -n r3 route add 10.5.1.0/24  via 10.5.23.1
ip -n r3 route add 10.5.2.0/24  via 10.5.23.1
ip -n r3 route add 10.5.12.0/30 via 10.5.23.1
