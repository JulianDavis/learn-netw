#!/usr/bin/env python3
"""Small UDP services for labs.

    udpsvc.py echo PORT             send every datagram back to where it came from
    udpsvc.py device PORT NAME      answer the datagram "DISCOVER" with "NAME"

Both listen on every address of the namespace they run in, which includes
its broadcast addresses.
"""
import socket
import sys


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] not in ("echo", "device") or (a[0] == "device" and len(a) < 3):
        sys.exit(__doc__)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(a[1])))
    while True:
        try:
            data, peer = s.recvfrom(65535)
            if a[0] == "echo":
                s.sendto(data, peer)
            elif data.strip() == b"DISCOVER":
                s.sendto(a[2].encode(), peer)
        except OSError:
            pass


if __name__ == "__main__":
    main()
