#!/bin/bash
# Reference solution for lab 10.3. Run as root from the root namespace.

for n in c1 c2 c3 c4; do
    ip netns add $n
    ip -n $n link set lo up
done

# macvlan: each child has its own MAC address on the parent's wire. Created
# in host's namespace (that is where the parent is), then moved.
i=1
for n in c1 c2; do
    ip -n host link add mv$i link eth0 type macvlan mode bridge
    ip -n host link set mv$i netns $n
    ip -n $n addr add 10.10.3.1$i/24 dev mv$i
    ip -n $n link set mv$i up
    i=$((i + 1))
done

# The parent cannot talk to its own macvlans: a frame the host sends on eth0
# goes to the wire, and a frame a child sends is never handed to eth0's own
# stack. The way round it is to make the host one more child. It keeps eth0
# for the rest of the LAN and uses the extra interface only for the two
# container addresses.
ip -n host link add mvhost link eth0 type macvlan mode bridge
ip -n host addr add 10.10.3.2/32 dev mvhost
ip -n host link set mvhost up
ip -n host route add 10.10.3.11/32 dev mvhost
ip -n host route add 10.10.3.12/32 dev mvhost

# ipvlan: the children share the parent's MAC address; the kernel tells them
# apart by IP address.
i=1
for n in c3 c4; do
    ip -n host link add iv$i link eth1 type ipvlan mode l2
    ip -n host link set iv$i netns $n
    ip -n $n addr add 10.10.4.1$i/24 dev iv$i
    ip -n $n link set iv$i up
    i=$((i + 1))
done
