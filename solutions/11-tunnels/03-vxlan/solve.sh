#!/bin/bash
# Reference solution for lab 11.3. Run as root from the root namespace.
vni=$(python3 -c 'import json; print(json.load(open("/run/netlab/state.json"))["data"]["vni"])')
declare -A vtep=([v1]=198.51.100.1 [v2]=203.0.113.1 [v3]=192.0.2.1)

for v in v1 v2 v3; do
    # No "remote" and no "group": this device does not know any peer yet.
    ip -n $v link add vx0 type vxlan id "$vni" local ${vtep[$v]} dstport 4789
    ip -n $v link set vx0 master br0
    ip -n $v link set vx0 up
    # The flood list: one all-zero entry per other VTEP. Frames to broadcast,
    # multicast and not-yet-learned addresses are copied to each of them
    # ("head-end replication"). Learned addresses get their own entries.
    for other in v1 v2 v3; do
        [ $other = $v ] && continue
        ip netns exec $v bridge fdb append 00:00:00:00:00:00 dev vx0 dst ${vtep[$other]}
    done
done
