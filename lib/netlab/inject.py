#!/usr/bin/env python3
"""Send raw Ethernet frames out of one interface.

Run inside a namespace:  ip netns exec h1 python3 inject.py eth0 <hex frame> [<hex frame> ...]
"""
import socket
import sys


def main():
    ifname, frames = sys.argv[1], sys.argv[2:]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((ifname, 0))
    for hexframe in frames:
        s.send(bytes.fromhex(hexframe))
    return 0


if __name__ == "__main__":
    sys.exit(main())
