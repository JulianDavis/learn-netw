#!/bin/bash
# Reference solution for lab 4.5. Run as root from the root namespace.

# h1: accept router advertisements again. The address and the default route
# then arrive with the next RA.
ip netns exec h1 sysctl -qw net.ipv6.conf.eth0.accept_ra=1

# h2: generate interface identifiers from a random secret (3) instead of the
# MAC address (0, EUI-64).
ip netns exec h2 sysctl -qw net.ipv6.conf.eth0.addr_gen_mode=3

# Taking a link down removes its IPv6 addresses; bringing it up starts over:
# a new link-local address, duplicate address detection, a router
# solicitation, and SLAAC from the advertisement that answers it. On h2 this
# is what gets rid of the old EUI-64 addresses; on h1 it only saves waiting
# for the next periodic RA.
for h in h1 h2; do
    ip -n "$h" link set dev eth0 down
    ip -n "$h" link set dev eth0 up
done
