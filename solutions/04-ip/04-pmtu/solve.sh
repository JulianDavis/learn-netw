#!/bin/bash
# Reference solution for lab 4.4. Run as root from the root namespace.

# The path MTU is whatever the narrowest link carries. Here it is read off r1;
# in the lab you find it from h1 with `ping -M do -s <size>` or by reading the
# "Frag needed ... (mtu = N)" error.
mtu=$(ip -n r1 -j link show dev eth1 | sed -n 's/.*"mtu":\([0-9]*\).*/\1/p')

# Tell h1 in advance, per route: packets for h2's network are built to fit
# the path, while eth0 and every other destination keep the full 1500.
ip -n h1 route add 10.4.41.0/24 via 10.4.4.1 mtu "$mtu"
