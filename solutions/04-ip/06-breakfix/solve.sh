#!/bin/bash
# Answer key for lab 4.6. Run as root from the root namespace.
# Which circuit is narrow and how h2 is broken change from run to run, so this
# script repairs every variant.

# Fault 1 -- one layer-2 circuit carried smaller frames than the routers at
# its ends were configured to send. A bridge drops what does not fit and, being
# layer 2, sends no ICMP: a path MTU black hole. Make the circuit carry 1500.
# (Equally correct: lower both routers' interfaces to the circuit's MTU, so
# that the routers send "fragmentation needed" and path MTU discovery works.)
for wan in wan1 wan2; do
    for dev in p1 p2 br0; do
        ip -n "$wan" link set dev "$dev" mtu 1500
    done
done

# Fault 2 -- h2: wrong gateway, wrong subnet or wrong prefix length. The plan
# says 10.4.6.3/24 with gateway 10.4.6.1.
ip -n h2 addr flush dev eth0
ip -n h2 addr add 10.4.6.3/24 dev eth0
ip -n h2 route replace default via 10.4.6.1
