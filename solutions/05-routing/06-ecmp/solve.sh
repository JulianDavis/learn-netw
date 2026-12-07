#!/bin/bash
# Reference solution for lab 5.6. Run as root from the root namespace.
#
#                  .2  r2  .9
#        10.5.60.0/30      10.5.60.8/30
#   h1 -- r1 .1                  .10 r4 -- h2
#        10.5.60.4/30      10.5.60.12/30
#                  .6  r3  .13

for r in r1 r4; do
    # Hash on addresses and ports, so that flows between one pair of hosts
    # spread over both paths.
    ip netns exec "$r" sysctl -qw net.ipv4.fib_multipath_hash_policy=1
    # Stop using a next hop as soon as its link loses carrier. Set before the
    # failure: the kernel re-divides the hash space when a link changes state.
    ip netns exec "$r" sysctl -qw net.ipv4.conf.all.ignore_routes_with_linkdown=1
done

ip -n r1 route add 10.5.64.0/24 nexthop via 10.5.60.2 nexthop via 10.5.60.6
ip -n r4 route add 10.5.61.0/24 nexthop via 10.5.60.9 nexthop via 10.5.60.13
