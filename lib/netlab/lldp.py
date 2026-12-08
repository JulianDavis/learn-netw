#!/usr/bin/env python3
"""LLDP (IEEE 802.1AB) frames, and a station that announces itself. Lab 14.3.

    lldp.py send IFACE CONF.json
        Send one LLDPDU out of IFACE every conf["interval"] seconds:

            {"interval": 1, "chassis": ["mac", "02:00:00:00:02:01"],
             "port": ["ifname", "ge-0/0/7"], "ttl": 120,
             "name": "sw-core-7f3a", "description": "...", "port_description": "...",
             "capabilities": [["bridge", "router"], ["bridge"]],
             "management": "10.14.3.1", "vlan": 30}

        chassis and port are [kind, value] with kind one of mac, ip, ifname,
        local. capabilities is [what the system can do, what is enabled].
        Everything from "name" on is optional.

The functions build and take apart LLDPDUs for the lab's checks.
"""
import json
import socket
import struct
import sys
import time

ETHERTYPE = 0x88CC
GROUP = "01:80:c2:00:00:0e"         # "nearest bridge": never forwarded by a bridge
END, CHASSIS, PORT, TTL, PORT_DESC, SYS_NAME, SYS_DESC, CAPS, MGMT, ORG = 0, 1, 2, 3, 4, 5, 6, 7, 8, 127
CHASSIS_SUB = {"mac": 4, "ip": 5, "ifname": 6, "local": 7}
PORT_SUB = {"mac": 3, "ip": 4, "ifname": 5, "local": 7}
CAP_BITS = {"other": 0, "repeater": 1, "bridge": 2, "wlan": 3, "router": 4, "telephone": 5,
            "docsis": 6, "station": 7}
OUI_8021 = bytes.fromhex("0080c2")


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def tlv(kind, value=b""):
    """One TLV: 7 bits of type, 9 bits of length, the value."""
    return struct.pack("!H", kind << 9 | len(value)) + value


def ident(table, kind, value):
    """The value of a chassis ID or port ID TLV: a subtype byte and the ID."""
    if kind == "mac":
        body = mac_bytes(value)
    elif kind == "ip":
        body = b"\x01" + socket.inet_aton(value)        # 1: the IANA address family number of IPv4
    else:
        body = value.encode()
    return bytes([table[kind]]) + body


def caps(names):
    return sum(1 << CAP_BITS[n] for n in names)


def management(ip, ifindex=1):
    addr = b"\x01" + socket.inet_aton(ip)
    return bytes([len(addr)]) + addr + b"\x02" + struct.pack("!I", ifindex) + b"\x00"


def lldpdu(conf, end=True):
    """The TLVs for a station described like the CONF of `send`."""
    out = tlv(CHASSIS, ident(CHASSIS_SUB, *conf["chassis"])) + tlv(PORT, ident(PORT_SUB, *conf["port"]))
    out += tlv(TTL, struct.pack("!H", conf.get("ttl", 120)))
    if "port_description" in conf:
        out += tlv(PORT_DESC, conf["port_description"].encode())
    if "name" in conf:
        out += tlv(SYS_NAME, conf["name"].encode())
    if "description" in conf:
        out += tlv(SYS_DESC, conf["description"].encode())
    if "capabilities" in conf:
        out += tlv(CAPS, struct.pack("!HH", caps(conf["capabilities"][0]), caps(conf["capabilities"][1])))
    if "management" in conf:
        out += tlv(MGMT, management(conf["management"]))
    if "vlan" in conf:
        out += tlv(ORG, OUI_8021 + b"\x01" + struct.pack("!H", conf["vlan"]))
    return out + (tlv(END) if end else b"")


def frame(src_mac, payload, dst=GROUP):
    return mac_bytes(dst) + mac_bytes(src_mac) + struct.pack("!H", ETHERTYPE) + payload


def parse(payload):
    """[(type, value), ...] up to and including the End TLV, or None if a TLV
    runs past the end of the payload."""
    out, i = [], 0
    while i < len(payload):
        if i + 2 > len(payload):
            return None
        head = int.from_bytes(payload[i:i + 2], "big")
        kind, length = head >> 9, head & 0x1FF
        if i + 2 + length > len(payload):
            return None
        out.append((kind, payload[i + 2:i + 2 + length]))
        i += 2 + length
        if kind == END:
            break
    return out


def send(iface, conf):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    with open(f"/sys/class/net/{iface}/address") as f:
        mac = f.read().strip()
    data = frame(mac, lldpdu(conf))
    print(f"announcing {conf.get('name', '?')} on {iface} every {conf.get('interval', 1)} s", flush=True)
    while True:
        try:
            s.send(data)
        except OSError as e:
            print(f"send: {e}", flush=True)
        time.sleep(conf.get("interval", 1))


def main(argv):
    if argv[:1] == ["send"] and len(argv) == 3:
        with open(argv[2]) as f:
            send(argv[1], json.load(f))
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
