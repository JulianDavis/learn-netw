#!/bin/bash
# Reference solution for lab 11.6. Run as root from the root namespace.
state() { python3 -c 'import json, sys; print(json.load(open("/run/netlab/state.json"))["data"][sys.argv[1]])' "$1"; }
mtu=$(state mtu)
side=$(state side)

# Fault 1: a route on one router covered the other router's public address
# and pointed into the tunnel, so the encapsulated packets were routed into
# the tunnel that was supposed to carry them. The kernel refuses (DeadLoop).
if [ "$side" = ra ]; then
    ip -n ra route del 203.0.113.0/24 dev gre1
else
    ip -n rb route del 198.51.100.0/24 dev gre1
fi

# Fault 2: the underlay's path MTU is smaller than the tunnel assumes, and
# the routers in between never say so. Tell the tunnel: its MTU is the
# path's minus the 24 bytes it adds. From then on ra and rb themselves answer
# oversized DF packets with "fragmentation needed".
ip -n ra link set gre1 mtu $((mtu - 24))
ip -n rb link set gre1 mtu $((mtu - 24))

# Fault 3: srv never hears "fragmentation needed" (its own firewall drops
# it), so it keeps sending segments of the size h1 announced. Rewrite the
# announcement: clamp the MSS in every SYN and SYN-ACK to what the path can
# carry. "rt mtu" takes the smaller of two MTUs, that of the route the
# packet is leaving by and that of the route back to its source, so one rule
# on one router covers both directions of every connection through it.
ip netns exec ra nft -f - <<'EOF'
table inet clamp {
    chain forward {
        type filter hook forward priority mangle;
        tcp flags syn tcp option maxseg size set rt mtu
    }
}
EOF
