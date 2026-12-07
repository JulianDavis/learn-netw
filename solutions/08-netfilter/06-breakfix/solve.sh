#!/bin/bash
# Reference solution for lab 8.6. Run as root from the root namespace.
gw() { ip netns exec gw "$@"; }

# Fault 1: the forward chain lets new connections out but never lets their
# answers back in. The SYN leaves, the SYN-ACK is dropped.
gw nft insert rule inet filter forward ct state established,related accept

# Fault 2: the destination NAT rule rewrites the packet, and then the forward
# chain (policy drop) has no rule for it. "ct status dnat" matches exactly the
# connections a dnat rule touched, whatever they were rewritten to.
gw nft add rule inet filter forward iifname '"eth1"' ct status dnat accept

# Fault 3: rule order. "drop everything from outside to port 22" stood before
# "accept admin", so the accept was never reached. Put an accept ahead of it.
admin=$(gw nft list chain inet filter input | sed -n 's/.*ip saddr \([0-9.]*\) tcp dport 22 accept.*/\1/p')
gw nft insert rule inet filter input ip saddr "$admin" tcp dport 22 accept

# Fault 4: nothing is wrong with the rules. The sensor's flow was first seen
# under last week's ruleset, and its conntrack entry still says "rewrite to
# the old collector". A nat chain is consulted for the first packet of a flow
# only, and every reading refreshes the entry, so it never expires. Delete it.
if command -v conntrack >/dev/null; then
    gw conntrack -D -p udp -s 203.0.113.60 >/dev/null 2>&1 || true
else
    gw python3 "$(dirname "$0")/../../../lib/netlab/ct.py" flush
fi
