#!/bin/bash
# Reference solution for lab 12.4. Run as root from the root namespace.
# Uses wg(8) if it is installed, the course's stand-in otherwise.
WG=wg
command -v wg >/dev/null || WG="python3 $(dirname "$0")/../../../lib/netlab/wg.py"
c() { ip netns exec c "$@"; }
MARK=51820          # any number that nothing else uses; wg-quick takes the listen port

# 1. Full tunnel, the way wg-quick does it.
#
# The peer may now be sent anything, and anything may come from it.
server=$(c $WG show wg0 dump | sed -n 2p | cut -f1)
c $WG set wg0 fwmark $MARK peer "$server" allowed-ips 0.0.0.0/0
# A default route into wg0, but in a table of its own ...
c ip route add default dev wg0 table $MARK
# ... which every packet uses, except the ones WireGuard itself sends: those
# carry the mark, skip this rule, and leave by the ordinary default route.
# Without the exception the encrypted packets would be routed into wg0 again.
c ip rule add not fwmark $MARK table $MARK
# Before that rule, ask the main table, ignoring its default route (a result
# with prefix length 0 is suppressed). That keeps the LAN, and anything else
# with a specific route, out of the tunnel.
c ip rule add table main suppress_prefixlength 0
# The split tunnel's route is now redundant.
c ip route del 10.12.41.0/24 dev wg0

# 2. DNS: ask the company's resolver. It is reached through the tunnel like
# everything else, so the home router no longer sees the queries.
echo "nameserver 10.12.41.53" > /etc/netns/c/resolv.conf

# 3 and 4. One rule set for both. Whatever c's own programs send must leave
# through wg0, or be WireGuard's encrypted traffic, or stay on the LAN.
# Everything else is refused: that covers IPv6 (the tunnel has none) and the
# moment when wg0 is down and the lookup falls through to the main table's
# default route.
c nft -f - <<'EOF'
table inet killswitch {
    chain output {
        type filter hook output priority filter; policy accept;
        oifname { "lo", "wg0" } accept
        meta mark 51820 accept
        ip daddr 192.168.7.0/24 udp dport != 53 accept
        ip daddr 192.168.7.0/24 meta l4proto != udp accept
        reject
    }
}
EOF
