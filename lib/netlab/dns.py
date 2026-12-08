#!/usr/bin/env python3
"""A resolver that knows a handful of names, and a lookup tool.

    dns.py serve BIND NAME=ADDRESS...
        Listen on UDP port 53 of BIND and answer A queries for the names
        given. Every other name does not exist (NXDOMAIN). Prints one line
        per query: who asked for what.

    dns.py query NAME [SERVER]
        Ask SERVER for the IPv4 address of NAME; without SERVER, ask the first
        `nameserver` in /etc/resolv.conf, as the C library's resolver would.
        Prints one of
            NAME is ADDRESS (says SERVER)
            NAME does not exist (says SERVER)
            no answer from SERVER
        Exit status 0 only for the first.

Inside a lab node /etc/resolv.conf is the node's own: `ip netns exec` mounts
/etc/netns/<node>/resolv.conf over it.
"""
import os
import socket
import struct
import sys

A, IN, NXDOMAIN = 1, 1, 3


def encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"


def decode_name(msg, off):
    """(name, offset after it). Follows compression pointers."""
    labels, end, hops = [], None, 0
    while True:
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = (n & 0x3F) << 8 | msg[off + 1]
            hops += 1
            if hops > 20:
                raise ValueError("pointer loop")
        elif n == 0:
            return ".".join(labels), end if end is not None else off + 1
        else:
            labels.append(msg[off + 1:off + 1 + n].decode(errors="replace"))
            off += 1 + n


def serve(bind, table):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((bind, 53))
    print(f"resolver on {bind}: {', '.join(table) or 'no names'}", flush=True)
    while True:
        msg, addr = s.recvfrom(1500)
        try:
            ident, flags, qd = struct.unpack("!HHH", msg[:6])
            name, off = decode_name(msg, 12)
            qtype, qclass = struct.unpack("!HH", msg[off:off + 4])
        except (struct.error, IndexError, ValueError):
            continue
        if flags & 0x8000 or qd != 1:
            continue
        question = msg[12:off + 4]
        ip = table.get(name.lower())
        print(f"{addr[0]} asks for {name}", flush=True)
        if ip is None:
            reply = struct.pack("!HHHHHH", ident, 0x8180 | NXDOMAIN, 1, 0, 0, 0) + question
        elif qtype != A or qclass != IN:
            reply = struct.pack("!HHHHHH", ident, 0x8180, 1, 0, 0, 0) + question       # the name exists; no such record
        else:
            reply = (struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question
                     + struct.pack("!HHHIH", 0xC00C, A, IN, 60, 4) + socket.inet_aton(ip))
        s.sendto(reply, addr)


def nameserver():
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                words = line.split("#", 1)[0].split()
                if len(words) >= 2 and words[0] == "nameserver":
                    return words[1]
    except OSError:
        pass
    sys.exit("dns.py: no nameserver line in /etc/resolv.conf")


def query(name, server, timeout=2.0):
    ident = int.from_bytes(os.urandom(2), "big")
    msg = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", A, IN)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((server, 53))
        s.send(msg)
        while True:
            reply = s.recv(1500)
            if len(reply) >= 12 and reply[:2] == msg[:2]:
                break
    except OSError:
        print(f"no answer from {server}")
        return 1
    flags, qd, an = struct.unpack("!HHH", reply[2:8])
    try:
        off = 12
        for _ in range(qd):
            _, off = decode_name(reply, off)
            off += 4
        for _ in range(an):
            _, off = decode_name(reply, off)
            rtype, _, _, rdlen = struct.unpack("!HHIH", reply[off:off + 10])
            if rtype == A and rdlen == 4:
                print(f"{name} is {socket.inet_ntoa(reply[off + 10:off + 14])} (says {server})")
                return 0
            off += 10 + rdlen
    except (struct.error, IndexError, ValueError):
        pass
    print(f"{name} does not exist (says {server})" if flags & 0xF == NXDOMAIN else f"{name} has no address (says {server})")
    return 1


def main(argv):
    if argv[:1] == ["serve"] and len(argv) >= 2:
        serve(argv[1], {n.lower().rstrip("."): ip for n, _, ip in (a.partition("=") for a in argv[2:])})
    elif argv[:1] == ["query"] and len(argv) in (2, 3):
        return query(argv[1], argv[2] if len(argv) == 3 else nameserver())
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
