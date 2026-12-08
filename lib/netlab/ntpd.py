#!/usr/bin/env python3
"""NTP servers with a clock of their own, for lab 14.4.

    ntpd.py serve CONF.json

        {"offset": 1234.567,            how far the servers' clock is ahead of the system clock (s)
         "processing": 0.15,            time between receiving a request and sending the answer (s)
         "servers": [{"bind": "10.14.41.2", "mode": "good", "stratum": 2, "refid": "10.14.99.7"},
                     {"bind": "10.14.41.9", "mode": "kod", "kiss": "RATE"}, ...]}

    One socket per address, UDP port 123. `refid` is four characters for a
    stratum 1 server (its reference clock) and an IPv4 address otherwise
    (the server it is synchronised to). Modes:

        good            a correct answer
        wrong-origin    the origin timestamp is not the client's transmit timestamp
        kod             a kiss-o'-death: stratum 0, the kiss code as the reference ID
        unsync          leap indicator 3: the server's clock is not synchronised
        echo            the request, sent back as it came
        wrong-mode      a correct answer, except that its mode is 5 (broadcast), not 4
        short           the first 40 bytes of an answer: no transmit timestamp
        other-source    a correct answer, sent from another of the addresses
        silent          nothing
"""
import json
import select
import socket
import struct
import sys
import time

PORT = 123
EPOCH = 2208988800          # seconds from 1900-01-01 to 1970-01-01
PACKET = struct.Struct("!BBbbII4sQQQQ")


def timestamp(unix):
    """Seconds since 1900 as 32.32 fixed point."""
    return int((unix + EPOCH) * (1 << 32)) & 0xFFFFFFFFFFFFFFFF


def refid_bytes(refid, stratum):
    if stratum <= 1:
        return refid.encode()[:4].ljust(4, b"\0")
    return socket.inet_aton(refid)


def serve(conf):
    offset, processing = conf["offset"], conf.get("processing", 0.0)
    socks = {}
    for srv in conf["servers"]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((srv["bind"], PORT))
        socks[s] = srv
    first = next(iter(socks))
    print(f"NTP on {', '.join(v['bind'] + ' (' + v['mode'] + ')' for v in socks.values())}", flush=True)
    while True:
        for s in select.select(list(socks), [], [])[0]:
            data, addr = s.recvfrom(1024)
            received = time.time() + offset
            srv = socks[s]
            mode = srv["mode"]
            print(f"{addr[0]} asks {srv['bind']} ({mode})", flush=True)
            if len(data) < 48 or data[0] & 7 != 3 or mode == "silent":
                continue
            if mode == "echo":
                s.sendto(data, addr)
                continue
            version = data[0] >> 3 & 7
            origin = int.from_bytes(data[40:48], "big")     # the client's transmit timestamp
            stratum = srv.get("stratum", 2)
            refid = refid_bytes(srv.get("refid", "10.14.99.1"), stratum)
            leap, reply_mode = 0, 5 if mode == "wrong-mode" else 4
            if mode == "wrong-origin":
                origin ^= 0x0000000100000000
            elif mode == "kod":
                stratum, refid, leap = 0, srv.get("kiss", "RATE").encode()[:4].ljust(4, b"\0"), 3
            elif mode == "unsync":
                leap = 3
            time.sleep(processing)
            now = time.time() + offset
            reply = PACKET.pack(leap << 6 | version << 3 | reply_mode, stratum, data[2] if data[2] < 128 else 6, -20,
                                0x00000800, 0x00001000, refid,
                                timestamp(now - 30), origin, timestamp(received), timestamp(now))
            if mode == "short":
                reply = reply[:40]
            (first if mode == "other-source" else s).sendto(reply, addr)


def main(argv):
    if argv[:1] == ["serve"] and len(argv) == 2:
        with open(argv[1]) as f:
            serve(json.load(f))
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
