#!/bin/bash
# Reference solution for lab 5.4. Run as root from the root namespace.

# srv has one default route, out of eth0. A request for 10.5.42.2 arrives on
# eth1; strict rp_filter asks "would I reach this sender through eth1?", gets
# "no, through eth0", and drops the packet. Make the answer yes for traffic
# that belongs to 10.5.42.2: a second table whose default leaves by eth1,
# selected by source address. The reverse-path lookup runs through the rules
# with the packet's destination as the source, so it lands in this table too.
ip -n srv route add default via 10.5.42.1 table 42
ip -n srv rule add from 10.5.42.2 lookup 42

# Connections srv originates should come from its service address rather than
# from whichever interface they happen to leave by: a preferred source on the
# route.
ip -n srv route replace default via 10.5.41.1 src 10.5.49.1
