#!/bin/bash
# Reference solution for lab 10.5. Run as root from the root namespace.
r() { ip -n r1 "$@"; }

# A VRF is a device with a routing table attached. Interfaces enslaved to it
# use that table instead of main (and keep their local routes there too).
r link add red type vrf table 10
r link add blue type vrf table 20
r link set red up
r link set blue up

# Enslave first, then address: the connected and local routes are created in
# the table of the VRF the interface is in at that moment.
r link set eth0 master red
r link set eth1 master red
r link set eth2 master blue
r link set eth3 master blue
r addr add 10.10.7.1/24 dev eth0
r addr add 10.10.8.1/24 dev eth1
r addr add 10.10.7.1/24 dev eth2
r addr add 10.10.8.1/24 dev eth3

# A router address that is not tied to a cable: a dummy interface, in red.
r link add lo-red type dummy
r link set lo-red master red
r addr add 10.10.255.1/32 dev lo-red
r link set lo-red up

# r1's management service listens on a socket that is bound to no device,
# which places it in the default VRF. Let such sockets accept connections
# arriving in any VRF.
ip netns exec r1 sysctl -qw net.ipv4.tcp_l3mdev_accept=1
