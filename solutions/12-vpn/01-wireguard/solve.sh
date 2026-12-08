#!/bin/bash
# Reference solution for lab 12.1. Run as root from the root namespace.
# Uses wg(8) if it is installed, the course's stand-in otherwise.
WG=wg
command -v wg >/dev/null || WG="python3 $(dirname "$0")/../../../lib/netlab/wg.py"
in_ns() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# A key pair per device. The private key never leaves its machine; the public
# key is what the others are told.
for n in ra rb road; do
    declare "priv_$n=$($WG genkey)"
    v="priv_$n"
    declare "pub_$n=$(echo "${!v}" | $WG pubkey)"
    ip -n $n link add wg0 type wireguard
done

# ra: the hub. Two peers. No endpoint for road: ra cannot know where a laptop
# is, and learns it from the first authenticated packet.
echo "$priv_ra" | in_ns ra $WG set wg0 private-key /dev/stdin listen-port 51820 \
    peer "$pub_rb" endpoint 203.0.113.1:51820 allowed-ips 10.12.0.2/32,10.12.2.0/24 \
    peer "$pub_road" allowed-ips 10.12.0.3/32
ip -n ra addr add 10.12.0.1/24 dev wg0
ip -n ra link set wg0 up
ip -n ra route add 10.12.2.0/24 dev wg0

# rb: one peer. AllowedIPs lists what may come from ra and what is sent to it.
echo "$priv_rb" | in_ns rb $WG set wg0 private-key /dev/stdin listen-port 51820 \
    peer "$pub_ra" endpoint 198.51.100.1:51820 allowed-ips 10.12.0.1/32,10.12.1.0/24
ip -n rb addr add 10.12.0.2/24 dev wg0
ip -n rb link set wg0 up
ip -n rb route add 10.12.1.0/24 dev wg0

# road: split tunnel. Only site A's LAN (and the VPN's own network) is routed
# into wg0; everything else keeps using the ordinary default route.
echo "$priv_road" | in_ns road $WG set wg0 private-key /dev/stdin \
    peer "$pub_ra" endpoint 198.51.100.1:51820 allowed-ips 10.12.0.0/24,10.12.1.0/24
ip -n road addr add 10.12.0.3/24 dev wg0
ip -n road link set wg0 up
ip -n road route add 10.12.1.0/24 dev wg0
