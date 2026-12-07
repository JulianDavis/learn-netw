#!/bin/bash
# Reference solution for lab 4.1. Run as root from the root namespace.

# 10.4.1.64/26: 64 addresses, .64 is the network, .127 the broadcast, so the
# usable hosts are .65 to .126. r1 has .65; h1 takes the last one.
ip -n h1 addr add 10.4.1.126/26 dev eth0
ip -n h1 route add default via 10.4.1.65

# h3 shares the wire but not the subnet. A route with a device and no gateway
# says "this destination is on-link here": the kernel ARPs for it directly.
ip -n h1 route add 192.168.77.3 dev eth0
# ...and the echo reply needs the same in the other direction.
ip -n h3 route add 10.4.1.126 dev eth0
