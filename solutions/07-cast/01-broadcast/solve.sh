#!/bin/bash
# Reference solution for the configuration part of lab 7.1 (the program is
# bfind.c next to this file). Run as root from the root namespace.

# far's query for 10.7.1.255 arrives on r1's eth1. For r1 the address is a
# broadcast address of its own (it has an interface in 10.7.1.0/24), so by
# default the datagram is delivered to r1's own sockets and goes no further.
# bc_forwarding makes r1 route it instead: it leaves eth0 as an Ethernet
# broadcast. Both conf/all and the interface the packet arrives on must be set.
ip netns exec r1 sysctl -qw net.ipv4.conf.all.bc_forwarding=1
ip netns exec r1 sysctl -qw net.ipv4.conf.eth1.bc_forwarding=1
