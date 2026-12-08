#!/bin/bash
# Reference solution for lab 11.1. Run as root from the root namespace.
key=$(python3 -c 'import json; print(json.load(open("/run/netlab/state.json"))["data"]["key"])')
A=198.51.100.1 B=203.0.113.1

# IPIP: the tunnel is an interface whose "wire" is the pair of public
# addresses. A route sends the other site's network into it.
ip -n ra link add ipip1 type ipip local $A remote $B
ip -n ra link set ipip1 up
ip -n ra route add 10.11.2.0/24 dev ipip1
ip -n rb link add ipip1 type ipip local $B remote $A
ip -n rb link set ipip1 up
ip -n rb route add 10.11.1.0/24 dev ipip1

# GRE between the same two addresses. The key lets the receiver tell this
# tunnel from any other GRE tunnel between the same endpoints; both ends must
# use the same one. csum adds a checksum over the GRE header and payload.
ip -n ra link add gre1 type gre local $A remote $B key "$key" csum
ip -n ra link set gre1 up
ip -n ra route add 10.11.4.0/24 dev gre1
ip -n rb link add gre1 type gre local $B remote $A key "$key" csum
ip -n rb link set gre1 up
ip -n rb route add 10.11.3.0/24 dev gre1
