#!/bin/bash
# Reference solution for lab 11.5. Run as root from the root namespace.
vni=$(python3 -c 'import json; print(json.load(open("/run/netlab/state.json"))["data"]["vni"])')
A=198.51.100.1 B=203.0.113.1

# A geneve device, like a vxlan one, carries Ethernet frames. Here it is not
# bridged but used as a routed link: it gets an address, the two routers ARP
# for each other through the tunnel, and a route points the remote LAN at the
# far end's tunnel address.
ip -n ra link add gnv0 type geneve id "$vni" remote $B
ip -n ra addr add 10.11.50.1/30 dev gnv0
ip -n ra link set gnv0 up
ip -n ra route add 10.11.52.0/24 via 10.11.50.2

ip -n rb link add gnv0 type geneve id "$vni" remote $A
ip -n rb addr add 10.11.50.2/30 dev gnv0
ip -n rb link set gnv0 up
ip -n rb route add 10.11.51.0/24 via 10.11.50.1

# The L2TPv3 equivalent (not part of the checks; needs the l2tp_eth module):
#
#   ip l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local $A remote $B
#   ip l2tp add session name l2tp0 tunnel_id 1 session_id 10 peer_session_id 10
#   ip addr add 10.11.60.1/30 dev l2tp0 ; ip link set l2tp0 up
