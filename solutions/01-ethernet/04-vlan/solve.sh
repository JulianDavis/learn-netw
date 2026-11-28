#!/bin/bash
# Reference solution for lab 1.4. Run from the root namespace as root.
for n in 1 2; do
    for vid in 10 20; do
        ip -n h$n link add link eth0 name eth0.$vid type vlan id $vid
        ip -n h$n addr add 10.1.$vid.$n/24 dev eth0.$vid
        ip -n h$n link set dev eth0.$vid up
    done
done
