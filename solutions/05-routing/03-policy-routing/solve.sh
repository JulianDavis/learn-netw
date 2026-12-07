#!/bin/bash
# Reference solution for lab 5.3. Run as root from the root namespace.

# Table 100: "the world as seen through isp2". The connected networks are
# copied in, or everything h2 sends, including packets for srv, would go to
# the ISP.
ip -n r1 route add default via 10.5.32.2 table 100
ip -n r1 route add 10.5.3.0/24  dev eth0 table 100
ip -n r1 route add 10.5.33.0/24 dev eth3 table 100

# Who uses it: h2 by source address, and anything carrying mark 2.
ip -n r1 rule add pref 1000 from 10.5.3.20 lookup 100
ip -n r1 rule add pref 1001 fwmark 2 lookup 100
