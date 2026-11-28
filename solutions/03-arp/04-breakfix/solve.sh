#!/bin/bash
# Answer key for lab 3.4. Run as root from the root namespace.
# One fault per client; fix the cause, not the symptom.

# h2 -- ARP was disabled on eth0 (NOARP), so it never resolves the server.
ip netns exec h2 ip link set dev eth0 arp on

# h3 -- a stale PERMANENT neighbour entry pinned the server to a bogus MAC;
#       delete it so dynamic ARP resolves the real one.
ip netns exec h3 ip neigh del 10.3.4.1 dev eth0

# h4 -- eth0 was on a /30 (10.3.4.4/30 = .4-.7), putting the server at .1
#       off-link; put it back on the /24 the rest of the segment uses.
ip netns exec h4 ip addr flush dev eth0
ip netns exec h4 ip addr add 10.3.4.4/24 dev eth0
