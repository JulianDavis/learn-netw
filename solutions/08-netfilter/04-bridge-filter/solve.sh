#!/bin/bash
# Reference solution for lab 8.4. Run as root from the root namespace.
#
# br_netfilter is loaded and net.bridge.bridge-nf-call-iptables is 1, so every
# IPv4 frame the bridge forwards between two of its ports is also run through
# the ip forward hook, with the bridge as input and output interface. The
# router's "drop everything but LAN to WAN" policy therefore applied to
# traffic between two hosts on the same switch.
#
# This solution keeps that behaviour and uses it: bridged traffic is allowed
# explicitly, except new conversations started by the camera.
ip netns exec fw nft -f - <<'EOF'
table ip filter {
    chain forward {
        # (established,related is already accepted by the first rule)
        iifname "br0" oifname "br0" ip saddr 10.8.4.30 drop
        iifname "br0" oifname "br0" accept
    }
}
EOF

# The other way, where the kernel has the bridge family (the Debian kernel
# does; the WSL kernel this was tested on does not):
#
#   sysctl -w net.bridge.bridge-nf-call-iptables=0      (in fw)
#   nft add table bridge lan
#   nft add chain bridge lan forward '{ type filter hook forward priority 0; }'
#   nft add rule bridge lan forward ct state established,related accept
#   nft add rule bridge lan forward ether type ip ip saddr 10.8.4.30 ip daddr 10.8.4.0/24 drop
#
# The camera's traffic to the outside is addressed, at layer 2, to fw itself
# and is not bridged, so that rule set would need care not to cut it off:
# hence "ip daddr 10.8.4.0/24" and no rule in the bridge input hook.
