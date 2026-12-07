#!/bin/bash
# Reference solution for lab 8.1. Run as root from the root namespace.
#
# Three rules, and each only works in one hook:
#   input    sees packets whose destination is the router itself
#   output   sees packets the router's own sockets send
#   forward  sees packets passing through
ip netns exec r1 nft -f - <<'EOF'
table ip lab {
    chain input {
        type filter hook input priority filter;
        ip saddr 10.8.1.2 icmp type echo-request drop
    }
    chain output {
        type filter hook output priority filter;
        ip daddr 10.8.2.2 tcp dport 8080 drop
    }
    chain forward {
        type filter hook forward priority filter;
        # Destination port, not source port: the replies of connections that
        # h2 opened to h1 come from port 8080 and must pass.
        ip saddr 10.8.1.2 ip daddr 10.8.2.2 tcp dport 8080 drop
    }
}
EOF
