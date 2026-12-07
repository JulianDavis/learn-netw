#!/bin/bash
# Reference solution for lab 6.6. Run as root from the root namespace.
#
# Which server has which fault differs from run to run, so this applies all
# three fixes to all three servers. Each fix is a no-op where nothing is wrong.

for s in s1 s2 s3; do
    conf=/run/netlab/$s-web.conf

    # Fault "bind": the service listens on 127.0.0.1, where only the server
    # itself can reach it. Clients get a RST: "connection refused".
    sed -i 's/^bind = .*/bind = 0.0.0.0/' "$conf"

    # Fault "backlog": listen(fd, 1). A burst of clients overflows the accept
    # queue; the kernel drops what does not fit and the clients retry after a
    # second or more.
    sed -i 's/^backlog = .*/backlog = 128/' "$conf"

    pkill -HUP -f "$conf"

    # Fault "mss": the interface takes 1300-byte packets but a route setting
    # makes the server announce MSS 1460, so clients send segments the server
    # never receives. Make the two agree: here by giving the interface the MTU
    # of the LAN it is on. Removing `advmss` from the route would do as well.
    ip -n "$s" link set dev eth0 mtu 1500
done
sleep 1
