#!/bin/bash
# Reference solution for lab 2.4. Run from the root namespace as root.
# STP goes on everywhere BEFORE the third link comes up, so there is never a storm.
for sw in sw1 sw2 sw3; do
    # forward_delay is in 1/100 s: 200 = 2 seconds in each of listening and learning.
    ip -n "$sw" link set dev br0 type bridge stp_state 1 forward_delay 200
done

# Lowest bridge ID wins the root election; priority is its most significant part.
ip -n sw3 link set dev br0 type bridge priority 4096

# Now close the triangle.
ip -n sw2 link set dev to-sw3 up
ip -n sw3 link set dev to-sw2 up
