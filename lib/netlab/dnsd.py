#!/usr/bin/env python3
"""DNS servers for lab 14.2: authoritative, recursive, and one that lies.

    dnsd.py auth CONF.json
        An authoritative server on UDP and TCP port 53 of `bind`:

            {"bind": "10.14.20.5",
             "zones": {"corp.lab": {"ttl": 300,
                                    "records": [["www.corp.lab", "A", "10.14.30.80"], ...],
                                    "delegations": {"sub.corp.lab": [["ns.sub.corp.lab", "10.1.2.3"]]}}},
             "delay": {"bank.lab": 0.3},
             "lame": ["pit.lab"]}

        Record types: A, NS, CNAME, TXT. A delegation is a list of name
        servers, each with its glue address or null. It answers from its
        zones, refers to delegated zones, never recurses, sets TC on a UDP
        answer of more than 512 bytes and sends a TCP answer in pieces.
        `delay` holds back answers for names under a suffix; for names under
        a `lame` suffix it refers the client back to itself, forever.

    dnsd.py recurse BIND ROOT
        A recursive resolver with a cache: resolves from the root server
        ROOT for clients that set RD. Logs every query it sends.

    dnsd.py forge IFACE CONF.json
        Sits on a router. For each query passing in on IFACE for a name
        under conf["match"], sends the client forged answers before the real
        one can arrive: one with the wrong ID, one from the wrong address,
        one from the wrong port, one for another question and the query
        itself, unanswered. conf["fake"] lists the addresses they give.
"""
import json
import os
import socket
import struct
import sys
import threading
import time

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "TXT": 16}
TYPE_NAME = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
QR, AA, TC, RD, RA = 0x8000, 0x0400, 0x0200, 0x0100, 0x0080
NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
UDP_MAX = 512


def norm(name):
    return name.rstrip(".").lower()


def wire_name(name):
    name = name.rstrip(".")
    if not name:
        return b"\0"
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def read_name(msg, off):
    """(name, offset after it); follows compression pointers. ValueError if malformed."""
    labels, end, hops = [], None, 0
    while True:
        if off >= len(msg):
            raise ValueError("name runs past the end")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise ValueError("pointer cut short")
            if end is None:
                end = off + 2
            off = (n & 0x3F) << 8 | msg[off + 1]
            hops += 1
            if hops > 20:
                raise ValueError("pointer loop")
        elif n & 0xC0:
            raise ValueError("bad label")
        elif n == 0:
            return ".".join(labels), end if end is not None else off + 1
        else:
            if off + 1 + n > len(msg):
                raise ValueError("label runs past the end")
            labels.append(msg[off + 1:off + 1 + n].decode(errors="replace"))
            off += 1 + n


class Message:
    """A parsed DNS message. Sections are lists of (name, type name, ttl, text)."""

    def __init__(self):
        self.id = self.flags = 0
        self.qname, self.qtype, self.question = None, None, b""
        self.answer, self.authority, self.additional = [], [], []

    @property
    def rcode(self):
        return self.flags & 0xF

    def __repr__(self):
        return (f"<dns id {self.id:04x} flags {self.flags:04x} {self.qname} "
                f"{TYPE_NAME.get(self.qtype, self.qtype)} an {len(self.answer)} "
                f"ns {len(self.authority)} ar {len(self.additional)}>")


def parse(data):
    """A Message, or None if `data` is not a well-formed DNS message with at
    most one question."""
    try:
        m = Message()
        m.id, m.flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        if qd > 1:
            return None
        if qd:
            m.qname, off = read_name(data, off)
            m.qname = norm(m.qname)
            m.qtype, _ = struct.unpack("!HH", data[off:off + 4])
            off += 4
            m.question = data[12:off]
        for section, count in ((m.answer, an), (m.authority, ns), (m.additional, ar)):
            for _ in range(count):
                name, off = read_name(data, off)
                rtype, _, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                rd = off + 10
                if rd + rdlen > len(data):
                    return None
                if rtype == 1 and rdlen == 4:
                    text = socket.inet_ntoa(data[rd:rd + 4])
                elif rtype in (2, 5):
                    text = norm(read_name(data, rd)[0])
                elif rtype == 6:
                    mname, o = read_name(data, rd)
                    rname, o = read_name(data, o)
                    text = f"{norm(mname)} {norm(rname)} {int.from_bytes(data[o:o + 4], 'big')}"
                elif rtype == 16:
                    parts, p = [], rd
                    while p < rd + rdlen:
                        parts.append(data[p + 1:p + 1 + data[p]].decode(errors="replace"))
                        p += 1 + data[p]
                    text = " ".join(parts)
                else:
                    text = data[rd:rd + rdlen].hex()
                section.append((norm(name), TYPE_NAME.get(rtype, f"TYPE{rtype}"), ttl, text))
                off = rd + rdlen
        return m
    except (struct.error, IndexError, ValueError):
        return None


def rdata(rtype, value):
    if rtype == "A":
        return socket.inet_aton(value)
    if rtype in ("NS", "CNAME"):
        return wire_name(value)
    if rtype == "TXT":
        parts = value if isinstance(value, list) else [value]
        return b"".join(bytes([len(p)]) + p.encode() for p in parts)
    if rtype == "SOA":
        mname, rname, serial = value
        return wire_name(mname) + wire_name(rname) + struct.pack("!IIIII", serial, 3600, 600, 86400, 60)
    raise ValueError(rtype)


def build(ident, flags, question, answer=(), authority=(), additional=(), qname=None):
    """A message from sections of (name, type name, ttl, value). An owner name
    equal to the question's is written as a pointer to it."""
    out = struct.pack("!HHHHHH", ident, flags, 1 if question else 0,
                      len(answer), len(authority), len(additional)) + question
    for section in (answer, authority, additional):
        for name, rtype, ttl, value in section:
            rd = rdata(rtype, value)
            owner = b"\xc0\x0c" if question and qname is not None and norm(name) == qname else wire_name(name)
            out += owner + struct.pack("!HHIH", TYPES[rtype], 1, ttl, len(rd)) + rd
    return out


def make_query(name, qtype, rd=False, ident=None):
    ident = int.from_bytes(os.urandom(2), "big") if ident is None else ident
    return struct.pack("!HHHHHH", ident, RD if rd else 0, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", qtype, 1)


def under(name, zone):
    return zone == "" or name == zone or name.endswith("." + zone)


# --- authoritative server -------------------------------------------------

class Auth:
    def __init__(self, conf):
        self.bind = conf["bind"]
        self.zones = {}
        for zname, z in conf["zones"].items():
            self.zones[norm(zname)] = {
                "ttl": z.get("ttl", 300),
                "records": [(norm(n), t, v if t in ("A", "TXT") else norm(v)) for n, t, v in z.get("records", [])],
                "delegations": {norm(c): [(norm(ns), glue) for ns, glue in nss]
                                for c, nss in z.get("delegations", {}).items()},
            }
        self.delay = {norm(k): v for k, v in conf.get("delay", {}).items()}
        self.lame = [norm(n) for n in conf.get("lame", [])]

    def lookup(self, qname, qtype):
        """(rcode, authoritative?, answer, authority, additional)."""
        for zone in self.lame:
            if under(qname, zone):
                ns = f"ns.{zone}"
                return NOERROR, False, [], [(zone, "NS", 300, ns)], [(ns, "A", 300, self.bind)]
        zname = max((z for z in self.zones if under(qname, z)), key=len, default=None)
        if zname is None:
            return REFUSED, False, [], [], []
        zone = self.zones[zname]
        ttl = zone["ttl"]
        for child, servers in zone["delegations"].items():
            if under(qname, child):
                return (NOERROR, False, [], [(child, "NS", ttl, ns) for ns, _ in servers],
                        [(ns, "A", ttl, glue) for ns, glue in servers if glue])
        want = TYPE_NAME.get(qtype)
        answer, cur, seen = [], qname, set()
        while True:
            here = [r for r in zone["records"] if r[0] == cur]
            exact = [(n, t, ttl, v) for n, t, v in here if t == want]
            if exact:
                return NOERROR, True, answer + exact, [], []
            alias = [r for r in here if r[1] == "CNAME"]
            if not alias or cur in seen:
                break
            seen.add(cur)
            answer.append((cur, "CNAME", ttl, alias[0][2]))
            cur = alias[0][2]
            if not under(cur, zname) or any(under(cur, c) for c in zone["delegations"]):
                return NOERROR, True, answer, [], []
        if answer:
            return NOERROR, True, answer, [], []
        soa = [(zname, "SOA", ttl, (f"ns.{zname}".strip("."), f"hostmaster.{zname}".strip("."), 2024010101))]
        exists = cur == zname or any(under(r[0], cur) for r in zone["records"])
        return (NOERROR if exists else NXDOMAIN), True, [], soa, []

    def respond(self, data, tcp=False):
        q = parse(data)
        if not q or q.flags & QR or q.qname is None:
            return None, 0
        rcode, aa, answer, authority, additional = self.lookup(q.qname, q.qtype)
        flags = QR | (AA if aa else 0) | (q.flags & RD) | rcode
        out = build(q.id, flags, q.question, answer, authority, additional, q.qname)
        if not tcp and len(out) > UDP_MAX:
            out = build(q.id, flags | TC, q.question)
        delay = max((v for k, v in self.delay.items() if under(q.qname, k)), default=0)
        return out, delay

    def serve_tcp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.bind, 53))
        s.listen(8)
        while True:
            conn, addr = s.accept()
            try:
                conn.settimeout(3)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                head = b""
                while len(head) < 2:
                    more = conn.recv(2 - len(head))
                    if not more:
                        raise OSError("closed")
                    head += more
                want, data = int.from_bytes(head, "big"), b""
                while len(data) < want:
                    more = conn.recv(want - len(data))
                    if not more:
                        raise OSError("closed")
                    data += more
                out, delay = self.respond(data, tcp=True)
                if out:
                    print(f"{addr[0]} asks over TCP: {parse(data)!r}", flush=True)
                    time.sleep(delay)
                    out = len(out).to_bytes(2, "big") + out
                    # A stream has no message boundaries: whoever reads this must
                    # cope with it arriving in pieces, the length prefix included.
                    for piece in (out[:1], out[1:9], out[9:200], out[200:]):
                        if piece:
                            conn.sendall(piece)
                            time.sleep(0.03)
            except OSError:
                pass
            finally:
                conn.close()

    def run(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.bind, 53))
        threading.Thread(target=self.serve_tcp, daemon=True).start()
        print(f"authoritative for {', '.join(z or '.' for z in self.zones)} on {self.bind}", flush=True)
        while True:
            data, addr = s.recvfrom(2048)
            out, delay = self.respond(data)
            if out:
                print(f"{addr[0]} asks: {parse(data)!r}", flush=True)
                time.sleep(delay)
                s.sendto(out, addr)


# --- recursive resolver ---------------------------------------------------

def exchange(server, query, timeout=1.5):
    """Send `query` to `server`; return the parsed answer or None. Retries
    over TCP when the UDP answer is truncated."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((server, 53))
        s.send(query)
        end = time.monotonic() + timeout
        while True:
            s.settimeout(max(0.01, end - time.monotonic()))
            data = s.recv(4096)
            m = parse(data)
            if m and m.id == int.from_bytes(query[:2], "big") and m.flags & QR and m.question == query[12:]:
                break
    except OSError:
        return None
    finally:
        s.close()
    if not m.flags & TC:
        return m
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        t.settimeout(timeout)
        t.connect((server, 53))
        t.sendall(len(query).to_bytes(2, "big") + query)
        buf = b""
        while len(buf) < 2 or len(buf) < 2 + int.from_bytes(buf[:2], "big"):
            more = t.recv(4096)
            if not more:
                return None
            buf += more
        return parse(buf[2:])
    except OSError:
        return None
    finally:
        t.close()


class Resolver:
    def __init__(self, root):
        self.root = root
        self.cache = {}         # (name, type) -> (expires, rcode, records)
        self.sent = 0

    def resolve(self, name, qtype, depth=0):
        """(rcode, answer records), iterating from the root."""
        name = norm(name)
        key = (name, qtype)
        hit = self.cache.get(key)
        if hit and hit[0] > time.monotonic():
            left = int(hit[0] - time.monotonic())
            return hit[1], [(n, t, min(ttl, left), v) for n, t, ttl, v in hit[2]]
        rcode, records = self.iterate(name, qtype, depth)
        if rcode == NOERROR and records:
            self.cache[key] = (time.monotonic() + min(r[2] for r in records), rcode, records)
        return rcode, records

    def iterate(self, name, qtype, depth):
        want = TYPE_NAME.get(qtype)
        chain, cur, server = [], name, self.root
        for _ in range(24):
            self.sent += 1
            print(f"  -> {server}: {cur} {want}", flush=True)
            m = exchange(server, make_query(cur, qtype))
            if not m:
                return SERVFAIL, []
            if m.rcode == NXDOMAIN:
                return NXDOMAIN, chain
            if m.rcode != NOERROR:
                return SERVFAIL, []
            moved = False
            while True:
                exact = [r for r in m.answer if r[0] == cur and r[1] == want]
                if exact:
                    return NOERROR, chain + exact
                alias = [r for r in m.answer if r[0] == cur and r[1] == "CNAME"]
                if not alias or len(chain) > 8:
                    break
                chain.append(alias[0])
                cur, moved = alias[0][3], True
            if moved:
                if len(chain) > 8:
                    return SERVFAIL, []
                server = self.root
                continue
            referral = [r for r in m.authority if r[1] == "NS" and under(cur, r[0])]
            if not referral:
                return NOERROR, chain
            glue = {r[0]: r[3] for r in m.additional if r[1] == "A"}
            with_glue = [glue[r[3]] for r in referral if r[3] in glue]
            if with_glue:
                server = with_glue[0]
            elif depth < 3:
                rcode, recs = self.resolve(referral[0][3], 1, depth + 1)
                addrs = [r[3] for r in recs if r[1] == "A"]
                if not addrs:
                    return SERVFAIL, []
                server = addrs[0]
            else:
                return SERVFAIL, []
        return SERVFAIL, []

    def run(self, bind):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((bind, 53))
        print(f"recursive resolver on {bind}, root {self.root}", flush=True)
        while True:
            data, addr = s.recvfrom(2048)
            q = parse(data)
            if not q or q.flags & QR or q.qname is None:
                continue
            print(f"{addr[0]} asks: {q.qname} {TYPE_NAME.get(q.qtype, q.qtype)}", flush=True)
            if not q.flags & RD:
                s.sendto(build(q.id, QR | RA | REFUSED, q.question), addr)
                continue
            rcode, records = self.resolve(q.qname, q.qtype)
            s.sendto(build(q.id, QR | RD | RA | rcode, q.question, records, qname=q.qname), addr)


# --- forger ---------------------------------------------------------------

def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp_frame(dst_mac, src_mac, src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload     # checksum 0: none
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), int.from_bytes(os.urandom(2), "big"),
                     0x4000, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + csum(ip).to_bytes(2, "big") + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + udp


def forge(iface, conf):
    match, fake = norm(conf["match"]), conf["fake"]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((iface, 0x0800))
    print(f"forging answers for *.{match} on {iface}", flush=True)
    while True:
        frame, addr = s.recvfrom(2048)
        if addr[2] == 4 or len(frame) < 42 or frame[12:14] != b"\x08\x00":      # 4: PACKET_OUTGOING
            continue
        ihl = (frame[14] & 0xF) * 4
        if frame[23] != 17:
            continue
        src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
        sport, dport = struct.unpack("!HH", frame[14 + ihl:18 + ihl])
        q = parse(frame[22 + ihl:])
        if dport != 53 or not q or q.flags & QR or q.qname is None or not under(q.qname, match):
            continue
        cmac, mymac = frame[6:12], frame[0:6]
        rd = q.flags & RD

        def answer(ident, question, qname, ip):
            return build(ident, QR | AA | rd, question, [(qname, "A", 3600, ip)], qname=qname)

        other = "x" + q.qname
        other_q = wire_name(other) + q.question[-4:]
        wrong_host = ".".join(dst.split(".")[:3] + [str(int(dst.split(".")[3]) ^ 1)])
        forged = [
            (dst, 53, answer(q.id ^ 0x0101, q.question, q.qname, fake[0])),     # a guessed ID
            (wrong_host, 53, answer(q.id, q.question, q.qname, fake[1])),       # not the server asked
            (dst, 5353, answer(q.id, q.question, q.qname, fake[2])),            # not its port 53
            (dst, 53, answer(q.id, other_q, other, fake[3])),                   # another question
            (dst, 53, frame[22 + ihl:]),                                        # the query, sent back
        ]
        for fsrc, fport, payload in forged:
            s.send(udp_frame(cmac, mymac, fsrc, src, fport, sport, payload))
        print(f"forged {len(forged)} answers to {src} for {q.qname}", flush=True)


def main(argv):
    if argv[:1] == ["auth"] and len(argv) == 2:
        with open(argv[1]) as f:
            Auth(json.load(f)).run()
    elif argv[:1] == ["recurse"] and len(argv) == 3:
        Resolver(argv[2]).run(argv[1])
    elif argv[:1] == ["forge"] and len(argv) == 3:
        with open(argv[2]) as f:
            forge(argv[1], json.load(f))
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
