#!/bin/bash
# Reference solution for lab 10.4. Run as root from the root namespace.

# Part 1. miimon: check each slave's carrier every 100 ms. Without it the
# bond has no way to notice a dead link and never fails over.
ip -n h1 link add bond0 type bond mode active-backup miimon 100
for dev in eth0 eth1; do
    ip -n h1 link set dev $dev down          # a slave must be down when it is added
    ip -n h1 link set dev $dev master bond0
done
ip -n h1 addr add 10.10.5.1/24 dev bond0
ip -n h1 link set bond0 up

# Part 2. Both ends speak LACP; lacp_rate fast sends an LACPDU every second,
# so a dead partner is noticed in 3 s instead of 90.
n=1
for node in a b; do
    ip -n $node link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast
    for dev in eth0 eth1; do
        ip -n $node link set dev $dev down
        ip -n $node link set dev $dev master bond0
    done
    ip -n $node addr add 10.10.6.$n/24 dev bond0
    ip -n $node link set bond0 up
    n=$((n + 1))
done
