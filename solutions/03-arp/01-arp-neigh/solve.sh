#!/bin/bash
# Reference solution for lab 3.1. Run as root from the root namespace.
# ARP stays off on both eth0; connectivity comes from static PERMANENT entries.
m1=$(ip -n h1 -j link show dev eth0 | sed -n 's/.*"address":"\([^"]*\)".*/\1/p')
m2=$(ip -n h2 -j link show dev eth0 | sed -n 's/.*"address":"\([^"]*\)".*/\1/p')
ip netns exec h1 ip neigh replace 10.3.1.2 lladdr "$m2" dev eth0 nud permanent
ip netns exec h2 ip neigh replace 10.3.1.1 lladdr "$m1" dev eth0 nud permanent
