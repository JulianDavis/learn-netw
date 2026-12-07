#!/bin/bash
# Reference solution for lab 8.2. Run as root from the root namespace.
#
# The whole ruleset is loaded in one transaction (nft -f): there is no moment
# at which the policy is drop and the rules that let you in are not there yet.
ip netns exec fw nft -f - <<'EOF'
table inet fw {
    set mgmt {
        type ipv4_addr
        elements = { 198.51.100.77 }
    }

    chain input {
        type filter hook input priority filter; policy drop;

        # Answers to what fw itself sent, and ICMP errors about it.
        ct state established,related accept
        ct state invalid drop
        iif "lo" accept

        icmp type echo-request accept
        iifname "eth0" tcp dport 22 accept
        iifname "eth1" ip saddr @mgmt tcp dport 22 accept
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        ct state established,related accept
        ct state invalid drop
        # New connections only from the inside outwards.
        iifname "eth0" oifname "eth1" accept
    }
}
EOF
