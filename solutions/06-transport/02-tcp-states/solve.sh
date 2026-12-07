#!/bin/bash
# Reference solution for lab 6.2. Run as root from the root namespace.

# Timestamps are offered by whoever sends the SYN and used only if both sides
# agree, so turning them off on the client is enough.
ip netns exec h1 sysctl -qw net.ipv4.tcp_timestamps=0

# The MSS a host advertises comes from the route to the peer: by default the
# route's MTU minus 40, or the route's advmss if it has one.
ip -n srv route change default via 10.6.20.1 advmss 1000
