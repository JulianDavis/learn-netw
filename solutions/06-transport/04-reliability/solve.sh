#!/bin/bash
# Reference solution for lab 6.4. Run as root from the root namespace.

# The delay r1 already applies towards srv (eth1), as tc reports it.
d=$(ip netns exec r1 tc qdisc show dev eth1 | grep -o 'delay [0-9.]*ms' | cut -d' ' -f2)

# netem acts on what an interface transmits. Towards h1 that is r1's eth0.
ip netns exec r1 tc qdisc add dev eth0 root netem delay "$d"

# Loss towards srv only. `change` replaces every parameter, so the delay has
# to be given again.
ip netns exec r1 tc qdisc change dev eth1 root netem delay "$d" loss 10%
