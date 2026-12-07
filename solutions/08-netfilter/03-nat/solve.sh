#!/bin/bash
# Reference solution for lab 8.3. Run as root from the root namespace.
ip netns exec gw nft -f - <<'EOF'
table ip nat {
    chain prerouting {
        type nat hook prerouting priority dstnat;

        # Port forward. No interface is named, so it also applies to packets
        # arriving from the inside: that is half of hairpin NAT.
        ip daddr 203.0.113.1 tcp dport 80 dnat to 192.168.8.80:8080
    }

    chain postrouting {
        type nat hook postrouting priority srcnat;

        # Everything leaving by the outside interface takes gw's address there.
        oifname "eth1" masquerade

        # The other half of hairpin NAT. An inside client that was redirected
        # to web must appear to come from gw, or web answers it directly and
        # the client drops the answer: it never talked to 192.168.8.80.
        iifname "eth0" oifname "eth0" ip saddr 192.168.8.0/24 masquerade
    }
}
EOF
