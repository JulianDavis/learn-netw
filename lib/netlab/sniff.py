#!/usr/bin/env python3
"""Capture frames on one interface; print one JSON object per frame.

Run inside a namespace:  ip netns exec h1 python3 sniff.py eth0 [max_seconds]
Prints READY once the socket is bound, then frames until SIGTERM or the timeout.

VLAN note: when a tag travels in skb metadata (the normal case on veth and on
NICs with VLAN offload) it is NOT in the bytes a packet socket returns. The
kernel reports it out of band through PACKET_AUXDATA, which is read here.
"""
import json
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 1 << 4
PKTTYPE = {0: "host", 1: "broadcast", 2: "multicast", 3: "otherhost", 4: "outgoing"}


def main():
    ifname = sys.argv[1]
    max_seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 15.0
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.bind((ifname, ETH_P_ALL))
        s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    except OSError as e:
        print(f"ERROR {e}", flush=True)
        return 1
    s.settimeout(0.2)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("READY", flush=True)
    start = time.monotonic()
    while time.monotonic() - start < max_seconds:
        try:
            data, anc, _flags, addr = s.recvmsg(65535, 256)
        except socket.timeout:
            continue
        vlan = None
        for level, ctype, cdata in anc:
            if level == SOL_PACKET and ctype == PACKET_AUXDATA and len(cdata) >= 20:
                # struct tpacket_auxdata
                status, _len, _snap, _mac, _net, tci, _tpid = struct.unpack("=IIIHHHH", cdata[:20])
                if status & TP_STATUS_VLAN_VALID:
                    vlan = tci & 0x0FFF
        print(json.dumps({
            "t": round(time.monotonic() - start, 4),
            "pkttype": PKTTYPE.get(addr[2], str(addr[2])),
            "vlan": vlan,
            "raw": data.hex(),
        }), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
