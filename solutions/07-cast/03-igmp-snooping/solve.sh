#!/bin/bash
# Reference solution for lab 7.3. Run as root from the root namespace.

# The group differs from run to run: read it from a host that has joined it.
group=$(ip -n rx1 maddr show dev eth0 | awk '$1 == "inet" && $2 ~ /^239\./ { print $2; exit }')

# 1. The switch learned rx1's and rx2's memberships from their reports
#    (bridge mdb show), but a bridge only forwards by that table while it knows
#    of an IGMP querier, because only a querier keeps the table current. With
#    none, it treats every group as unknown, and this switch does not flood
#    unknown multicast. Make the bridge itself the querier. It takes one query
#    response interval (10 s) before the table is used.
ip -n sw1 link set dev br0 type bridge mcast_querier 1

# 2. mon's port gets every group: mark it as a multicast router port, for good
#    (1 would mean "learn it from queries and PIM hellos seen on the port").
ip -n sw1 link set dev p5 type bridge_slave mcast_router 2

# 3. legacy never reports, so its membership is entered by hand.
ip netns exec sw1 bridge mdb add dev br0 port p6 grp "$group" permanent
