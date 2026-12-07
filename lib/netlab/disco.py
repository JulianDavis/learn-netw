#!/usr/bin/env python3
"""Simulated devices that announce themselves: mDNS/DNS-SD and SSDP.

    disco.py mdns IFACE CONFIG          answer mDNS queries (224.0.0.251:5353)
    disco.py ssdp-device IFACE CONFIG   answer SSDP searches (239.255.255.250:1900)
                                        and announce the device every few seconds
    disco.py ssdp-search IFACE [SECS]   send an SSDP search every SECS seconds
                                        (default 3) and print the answers

CONFIG is a JSON file.

For `mdns`:
    {"records": [["cam-1.local", "A", "10.7.5.21"],
                 ["_http._tcp.local", "PTR", "cam-1._http._tcp.local"],
                 ["cam-1._http._tcp.local", "SRV", 80, "cam-1.local"],
                 ["cam-1._http._tcp.local", "TXT", ["model=X", "fw=1.0"]]],
     "malformed": ["trap.local"]}
A query is answered with every record of the asked name and type. Answers to
queries that do not come from port 5353 are sent by unicast to the asker, as
RFC 6762 section 6.7 prescribes for one-shot queriers. A query for a name in
"malformed" is answered with a series of deliberately broken messages.

For `ssdp-device`:
    {"server": "Linux/3.10.40 UPnP/1.0 Acme-TV/2.1", "location": "http://10.7.5.30:49152/desc.xml",
     "usn": "uuid:...", "st": "upnp:rootdevice"}
"""
import json
import socket
import struct
import sys
import time

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
TYPES = {"A": 1, "PTR": 12, "TXT": 16, "SRV": 33}


def group_socket(ifname, group, port):
    """A UDP socket bound to `port` that has joined `group` on `ifname` and
    sends its own multicast out of `ifname`."""
    mreqn = lambda g: struct.pack("4s4si", socket.inet_aton(g), bytes(4), socket.if_nametoindex(ifname))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if port:
        s.bind(("", port))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreqn(group))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, mreqn("0.0.0.0"))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    return s


# --- DNS messages ----------------------------------------------------------

class Message:
    """Builds a DNS message, compressing names against those already written."""

    def __init__(self, ident, flags):
        self.buf = bytearray(struct.pack("!HHHHHH", ident, flags, 0, 0, 0, 0))
        self.seen = {}      # lower-case name suffix -> offset

    def name(self, name):
        labels = [l for l in name.split(".") if l]
        for i in range(len(labels)):
            suffix = ".".join(labels[i:]).lower()
            if suffix in self.seen:
                self.buf += struct.pack("!H", 0xC000 | self.seen[suffix])
                return
            if len(self.buf) < 0x3FFF:
                self.seen[suffix] = len(self.buf)
            raw = labels[i].encode()
            self.buf += bytes([len(raw)]) + raw
        self.buf.append(0)

    def question(self, name, qtype, qclass=1):
        self.name(name)
        self.buf += struct.pack("!HH", qtype, qclass)
        self._count(4)

    def record(self, name, rtype, value, ttl=10, section=6):
        self.name(name)
        self.buf += struct.pack("!HHIH", TYPES[rtype], 1, ttl, 0)
        start = len(self.buf)
        if rtype == "A":
            self.buf += socket.inet_aton(value)
        elif rtype == "PTR":
            self.name(value)
        elif rtype == "SRV":
            port, target = value
            self.buf += struct.pack("!HHH", 0, 0, port)
            self.name(target)
        elif rtype == "TXT":
            for text in value:
                raw = text.encode()
                self.buf += bytes([len(raw)]) + raw
        struct.pack_into("!H", self.buf, start - 2, len(self.buf) - start)
        self._count(section)

    def _count(self, off):
        struct.pack_into("!H", self.buf, off, struct.unpack_from("!H", self.buf, off)[0] + 1)

    def bytes(self):
        return bytes(self.buf)


def read_name(msg, off):
    """Decode the name at `off`. Returns (name, offset after it). Raises ValueError."""
    labels, end, hops = [], None, 0
    while True:
        if off >= len(msg):
            raise ValueError("name runs past the end")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg) or hops > 64:
                raise ValueError("bad pointer")
            end = end if end is not None else off + 2
            off, hops = ((n & 0x3F) << 8) | msg[off + 1], hops + 1
        elif n == 0:
            return ".".join(labels), end if end is not None else off + 1
        else:
            if n > 63 or off + 1 + n > len(msg):
                raise ValueError("bad label")
            labels.append(msg[off + 1:off + 1 + n].decode(errors="replace"))
            off += 1 + n


def parse_query(msg):
    """(id, [(name, qtype, qclass)]) of a query, or None."""
    try:
        ident, flags, qd = struct.unpack_from("!HHH", msg)
        if flags & 0x8000:
            return None
        off, questions = 12, []
        for _ in range(qd):
            name, off = read_name(msg, off)
            qtype, qclass = struct.unpack_from("!HH", msg, off)
            off += 4
            questions.append((name, qtype, qclass))
        return ident, questions
    except (ValueError, struct.error):
        return None


def broken_messages(ident, name):
    """Responses a careless parser trips over. `name` was asked for with type A."""
    hdr = lambda an, ar=0: struct.pack("!HHHHHH", ident, 0x8400, 0, an, 0, ar)
    label = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    rr = lambda rdata, rdlen=None: struct.pack("!HHIH", 1, 1, 10, len(rdata) if rdlen is None else rdlen) + rdata
    return [
        # the answer's name is a compression pointer to itself
        hdr(1) + b"\xc0\x0c" + rr(bytes([192, 0, 2, 1])),
        # two pointers that point at each other
        hdr(1) + b"\xc0\x0e\xc0\x0c" + rr(bytes([192, 0, 2, 2])),
        # RDLENGTH says 4, the message ends after 2 bytes of RDATA
        hdr(1) + label + rr(bytes([192, 0]), rdlen=4),
        # not even a whole header
        hdr(1)[:5],
        # a good first answer, then a second one cut off in the middle:
        # a message that cannot be parsed to its end should be ignored whole
        hdr(2) + label + rr(bytes([192, 0, 2, 5])) + b"\xc0\x0c" + struct.pack("!HH", 1, 1),
        # a label length that runs past the end of the message
        hdr(1) + b"\x3ftrap",
        # a pointer to an offset beyond the end
        hdr(1) + b"\xc3\xff" + rr(bytes([192, 0, 2, 7])),
        # an A record whose RDLENGTH is not 4
        hdr(1) + label + rr(bytes([192, 0, 2])),
        # ANCOUNT says 3, there is nothing after the header
        hdr(3),
        # well-formed, but the record sits in the additional section: no
        # answer at all, and something extra that nobody asked for
        hdr(0, ar=1) + label + rr(bytes([192, 0, 2, 9])),
    ]


def mdns(ifname, conf):
    records = [(r[0], r[1], tuple(r[2:]) if r[1] == "SRV" else r[2]) for r in conf.get("records", [])]
    malformed = {n.lower() for n in conf.get("malformed", [])}
    s = group_socket(ifname, *MDNS)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    print(f"mdns: answering for {sorted({r[0] for r in records} | malformed)}", flush=True)
    while True:
        data, peer = s.recvfrom(9000)
        q = parse_query(data)
        if not q:
            continue
        ident, questions = q
        legacy = peer[1] != MDNS[1]
        dest = peer if legacy else MDNS
        for name, qtype, qclass in questions:
            if qclass & 0x7FFF != 1:
                continue
            if name.lower() in malformed:
                for m in broken_messages(ident, name):
                    s.sendto(m, dest)
                continue
            hits = [r for r in records if r[0].lower() == name.lower() and TYPES[r[1]] == qtype]
            if not hits:
                continue
            m = Message(ident if legacy else 0, 0x8400)
            if legacy:
                m.question(name, qtype)
            for owner, rtype, value in hits:
                m.record(owner, rtype, value)
            # As real responders do, add what the asker will want next.
            for owner, rtype, value in hits:
                if rtype == "PTR":
                    for extra in records:
                        if extra[0].lower() == value.lower() and extra[1] in ("SRV", "TXT"):
                            m.record(*extra, section=10)
            s.sendto(m.bytes(), dest)


# --- SSDP --------------------------------------------------------------------

def ssdp_device(ifname, conf):
    s = group_socket(ifname, *SSDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(1)
    common = (f"CACHE-CONTROL: max-age=1800\r\nLOCATION: {conf['location']}\r\n"
              f"SERVER: {conf['server']}\r\nUSN: {conf['usn']}::{conf['st']}\r\n")
    answer = f"HTTP/1.1 200 OK\r\n{common}EXT:\r\nST: {conf['st']}\r\n\r\n".encode()
    notify = (f"NOTIFY * HTTP/1.1\r\nHOST: {SSDP[0]}:{SSDP[1]}\r\n{common}"
              f"NT: {conf['st']}\r\nNTS: ssdp:alive\r\n\r\n").encode()
    print("ssdp: device up", flush=True)
    next_notify = 0
    while True:
        if time.monotonic() >= next_notify:
            s.sendto(notify, SSDP)
            next_notify = time.monotonic() + 4
        try:
            data, peer = s.recvfrom(9000)
        except socket.timeout:
            continue
        if data.startswith(b"M-SEARCH"):
            s.sendto(answer, peer)


def ssdp_search(ifname, every=3.0):
    s = group_socket(ifname, SSDP[0], 0)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    search = (f"M-SEARCH * HTTP/1.1\r\nHOST: {SSDP[0]}:{SSDP[1]}\r\n"
              'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n').encode()
    while True:
        s.sendto(search, SSDP)
        end = time.monotonic() + every
        while time.monotonic() < end:
            s.settimeout(max(0.05, end - time.monotonic()))
            try:
                data, peer = s.recvfrom(9000)
                print(f"answer from {peer[0]}: {len(data)} bytes", flush=True)
            except socket.timeout:
                pass


def main():
    a = sys.argv[1:]
    if len(a) == 3 and a[0] in ("mdns", "ssdp-device"):
        with open(a[2]) as f:
            conf = json.load(f)
        return (mdns if a[0] == "mdns" else ssdp_device)(a[1], conf)
    if len(a) in (2, 3) and a[0] == "ssdp-search":
        return ssdp_search(a[1], float(a[2]) if len(a) == 3 else 3.0)
    sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
