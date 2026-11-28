#!/bin/bash
# Reference solution for lab 2.1. Run from the root namespace as root.
ip -n sw1 link add name br0 type bridge
for p in p1 p2 p3; do
    ip -n sw1 link set dev "$p" master br0
done
ip -n sw1 link set dev br0 up
