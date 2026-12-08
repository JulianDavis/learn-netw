#!/bin/bash
# Reference solution for lab 11.2. Run as root from the root namespace.
A=198.51.100.1 B=203.0.113.1

# A 1500-byte packet from h1 becomes 14 (Ethernet) + 4 (GRE) + 20 (IP) bytes
# longer. Make room in the underlay: both ends of both links.
ip -n ra link set wan mtu 1600
ip -n core link set eth0 mtu 1600
ip -n core link set eth1 mtu 1600
ip -n rb link set wan mtu 1600

# gretap is GRE that carries Ethernet frames, so its interface is an Ethernet
# device and can be a bridge port. "ttl 64": by default the outer header
# inherits the TTL of the IP packet inside the frame, so a packet sent with
# TTL 1 (much multicast is) would die at the first router of the underlay.
ip -n ra link add gt1 type gretap local $A remote $B ttl 64
ip -n ra link set gt1 mtu 1500
ip -n ra link set gt1 master br0
ip -n ra link set gt1 up

ip -n rb link add gt1 type gretap local $B remote $A ttl 64
ip -n rb link set gt1 mtu 1500
ip -n rb link set gt1 master br0
ip -n rb link set gt1 up
