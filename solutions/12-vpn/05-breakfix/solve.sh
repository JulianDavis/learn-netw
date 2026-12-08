#!/bin/bash
# Reference solution for lab 12.5. Run as root from the root namespace.
# The faults differ from run to run; this puts all three routers right
# whichever they are. Uses wg(8) if installed, the course's stand-in otherwise.
WG=wg
command -v wg >/dev/null || WG="python3 $(dirname "$0")/../../../lib/netlab/wg.py"
in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
pubkey() { in_ns "$1" $WG show wg0 dump | head -n 1 | cut -f2; }

# Fault: a stale public key on the hub (one spoke generated a new key pair),
# and fault: overlapping AllowedIPs on the hub. Both are cured by giving the
# hub exactly two peers: the keys the spokes use now, and for each its own
# tunnel address and its own LAN, nothing else.
for old in $(in_ns hub $WG show wg0 dump | tail -n +2 | cut -f1); do
    in_ns hub $WG set wg0 peer "$old" remove
done
in_ns hub $WG set wg0 \
    peer "$(pubkey s1)" allowed-ips 10.12.0.2/32,10.12.51.0/24 \
    peer "$(pubkey s2)" allowed-ips 10.12.0.3/32,10.12.52.0/24

hub_key=$(pubkey hub)
for s in s1 s2; do
    # Fault: the hub's public network routed into the tunnel, which includes
    # the endpoint itself: the encrypted packets go back into wg0.
    ip -n $s route del 198.51.100.0/24 dev wg0 2>/dev/null || true     # only one spoke has it
    in_ns $s $WG set wg0 peer "$hub_key" allowed-ips 10.12.0.0/16
    # Fault: an MTU of 1500 on wg0. The encrypted packet is then up to 1560
    # bytes, leaves in two fragments, and the core drops fragments.
    ip -n $s link set wg0 mtu 1420
done
