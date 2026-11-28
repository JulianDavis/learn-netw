#!/bin/bash
# Reference solution for lab 2.3. Run from the root namespace as root.
for sw in sw1 sw2; do
    b() { ip netns exec "$sw" bridge "$@"; }

    ip -n "$sw" link set dev br0 type bridge vlan_filtering 1

    # Access ports: one VLAN, classify untagged ingress into it, untag on egress.
    b vlan del dev p1 vid 1
    b vlan add dev p1 vid 10 pvid untagged
    b vlan del dev p2 vid 1
    b vlan add dev p2 vid 20 pvid untagged

    # Trunk: member of both, tagged. No native VLAN.
    b vlan del dev trunk vid 1
    b vlan add dev trunk vid 10
    b vlan add dev trunk vid 20
done
