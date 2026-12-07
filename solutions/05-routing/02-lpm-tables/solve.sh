#!/bin/bash
# Reference solution for lab 5.2. Run as root from the root namespace.
# gwa is 10.5.21.2, gwb 10.5.22.2, gwc 10.5.23.2. 10.52.0.0/16 via gwa is
# already there; every route below is more specific and so wins inside its range.

ip -n r0 route add 10.52.16.0/20 via 10.5.22.2              # 10.52.16.0 - 10.52.31.255 -> gwb
ip -n r0 route add 10.52.20.0/24 via 10.5.23.2              # ...except this /24 -> gwc
ip -n r0 route add blackhole 10.52.20.128/25                # ...whose upper half is discarded
ip -n r0 route add unreachable 10.52.21.0/24                # refused, with an ICMP error

# Same prefix, higher metric: unused while the route above exists.
ip -n r0 route add 10.52.16.0/20 via 10.5.21.2 metric 200
