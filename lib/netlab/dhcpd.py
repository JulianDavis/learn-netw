#!/usr/bin/env python3
"""A small DHCP server, a relay agent and a client, for lab 14.1.

    dhcpd.py serve CONF.json
        Answer on UDP port 67 of one interface. The configuration is read
        again whenever the file changes:

            {"iface": "eth0", "server": "10.14.1.2", "delay": 0.0,
             "leases": "/run/netlab/dhcp-leases.json", "faults": [],
             "pools": [{"net": "10.14.1.0/24", "first": 100, "count": 40,
                        "router": "10.14.1.1", "dns": "10.14.1.2",
                        "domain": "lab.example", "lease": 600}]}

        A request is served from the pool that contains giaddr (a relayed
        request) or, without one, the server's own address. `leases` is
        where the table of MAC -> address is written. `faults` makes the
        server misbehave, to test a client:

            wrong-xid, wrong-mac, wrong-op, bad-cookie, truncated
                        before each OFFER, a reply that is not a valid answer
                        to this client, each offering another address
            late-offer  before each ACK, one more OFFER of another address
            nak-once    the first REQUEST of every client is refused
            silent      no answers at all

    dhcpd.py relay CLIENT_IFACE SERVER
        A relay agent (RFC 1542): pass what clients broadcast on
        CLIENT_IFACE to SERVER with giaddr filled in, and the answers back.

    dhcpd.py client IFACE [--loop SECONDS] [--no-broadcast]
        Obtain a lease and print it, without configuring the interface.
        With --loop: release it and start again, forever, so that there is
        always an exchange to watch. --no-broadcast leaves the BOOTP
        broadcast flag clear.
"""
import fcntl
import ipaddress
import json
import os
import socket
import struct
import sys
import time

SERVER_PORT, CLIENT_PORT = 67, 68
BOOTREQUEST, BOOTREPLY = 1, 2
MAGIC = bytes.fromhex("63825363")
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
TYPE_NAME = {DISCOVER: "DISCOVER", OFFER: "OFFER", REQUEST: "REQUEST", DECLINE: "DECLINE",
             ACK: "ACK", NAK: "NAK", RELEASE: "RELEASE", INFORM: "INFORM"}
O_PAD, O_MASK, O_ROUTER, O_DNS, O_DOMAIN = 0, 1, 3, 6, 15
O_REQUESTED, O_LEASE, O_TYPE, O_SERVER, O_PARAMS, O_MESSAGE, O_END = 50, 51, 53, 54, 55, 56, 255
SO_BINDTODEVICE = 25
SIOCSARP, ATF_COM, ARPHRD_ETHER = 0x8955, 0x02, 1
BROADCAST_FLAG = 0x8000


class Message:
    """A BOOTP message with DHCP options. Addresses are dotted strings,
    chaddr a 'aa:bb:..' string, options a dict of code -> bytes."""

    def __init__(self, op=BOOTREQUEST, xid=0, flags=0, ciaddr="0.0.0.0", yiaddr="0.0.0.0",
                 siaddr="0.0.0.0", giaddr="0.0.0.0", chaddr="00:00:00:00:00:00", hops=0, secs=0,
                 options=None):
        self.op, self.xid, self.flags, self.hops, self.secs = op, xid, flags, hops, secs
        self.ciaddr, self.yiaddr, self.siaddr, self.giaddr = ciaddr, yiaddr, siaddr, giaddr
        self.chaddr = chaddr
        self.options = dict(options or {})
        self.order = list(self.options)     # the order options were found in, or are written in

    @property
    def type(self):
        t = self.options.get(O_TYPE)
        return t[0] if t and len(t) == 1 else None

    def ip(self, code):
        v = self.options.get(code)
        return socket.inet_ntoa(v[:4]) if v and len(v) >= 4 else None

    def pack(self, pad_to=300, raw_options=None, cookie=MAGIC):
        head = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", self.op, 1, 6, self.hops, self.xid,
                           self.secs, self.flags,
                           *(socket.inet_aton(a) for a in (self.ciaddr, self.yiaddr, self.siaddr, self.giaddr)),
                           bytes.fromhex(self.chaddr.replace(":", "")), b"", b"")
        if raw_options is None:
            raw_options = b""
            for code in self.order:
                if code == O_PAD:
                    raw_options += b"\0"
                else:
                    v = self.options[code]
                    raw_options += bytes([code, len(v)]) + v
            raw_options += bytes([O_END])
        msg = head + cookie + raw_options
        return msg + bytes(max(0, pad_to - len(msg)))

    def __repr__(self):
        return (f"<{TYPE_NAME.get(self.type, self.type)} xid {self.xid:08x} {self.chaddr} "
                f"ci {self.ciaddr} yi {self.yiaddr} gi {self.giaddr} flags {self.flags:04x}>")


def parse(data):
    """A Message, or None if `data` is not a well-formed BOOTP message with
    the DHCP cookie and an option field that ends with the end option."""
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    op, htype, hlen, hops, xid, secs, flags = struct.unpack("!BBBBIHH", data[:12])
    m = Message(op=op, xid=xid, flags=flags, hops=hops, secs=secs,
                ciaddr=socket.inet_ntoa(data[12:16]), yiaddr=socket.inet_ntoa(data[16:20]),
                siaddr=socket.inet_ntoa(data[20:24]), giaddr=socket.inet_ntoa(data[24:28]),
                chaddr=":".join(f"{b:02x}" for b in data[28:34]))
    m.htype, m.hlen, m.length = htype, hlen, len(data)
    i = 240
    while True:
        if i >= len(data):
            return None
        code = data[i]
        if code == O_END:
            m.end = i
            return m
        if code == O_PAD:
            i += 1
            continue
        if i + 2 > len(data) or i + 2 + data[i + 1] > len(data):
            return None
        m.options[code] = data[i + 2:i + 2 + data[i + 1]]
        m.order.append(code)
        i += 2 + data[i + 1]


def udp_socket(iface, port, addr="0.0.0.0", device=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if device:
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode() + b"\0")
    s.bind((addr, port))
    return s


def set_neighbour(sock, iface, ip, mac):
    """Enter ip -> mac in the neighbour table (SIOCSARP, as dnsmasq does), so
    that a datagram can be sent to a client that cannot answer ARP for its
    new address yet."""
    def sockaddr(family, data):
        return struct.pack("H14s", family, data)
    req = (sockaddr(socket.AF_INET, bytes(2) + socket.inet_aton(ip))
           + sockaddr(ARPHRD_ETHER, bytes.fromhex(mac.replace(":", "")))
           + struct.pack("i", ATF_COM) + sockaddr(0, b"") + struct.pack("16s", iface.encode()))
    try:
        fcntl.ioctl(sock, SIOCSARP, req)
    except OSError as e:
        print(f"SIOCSARP {ip} {mac}: {e}", flush=True)


def to_client(sock, iface, m, data):
    """Send a reply the way RFC 2131 section 4.1 says a server (or relay) on
    the client's link does."""
    if m.type != NAK and m.ciaddr != "0.0.0.0":
        dst = m.ciaddr
    elif m.flags & BROADCAST_FLAG or m.type == NAK:
        dst = "255.255.255.255"
    else:
        dst = m.yiaddr
        set_neighbour(sock, iface, m.yiaddr, m.chaddr)
    try:
        sock.sendto(data, (dst, CLIENT_PORT))
    except OSError as e:
        print(f"send to {dst}: {e}", flush=True)


# --- server ---------------------------------------------------------------

class Server:
    def __init__(self, path):
        self.path, self.mtime = path, None
        self.leases = {}        # pool net -> {mac: ip}
        self.naked = set()
        self.reload()
        self.sock = udp_socket(self.conf["iface"], SERVER_PORT)

    def reload(self):
        try:
            mtime = os.stat(self.path).st_mtime_ns
            if mtime == self.mtime:
                return
            with open(self.path) as f:
                self.conf = json.load(f)
            self.mtime = mtime
            self.naked = set()
            print(f"configuration loaded: faults {self.conf.get('faults', [])}", flush=True)
        except (OSError, ValueError) as e:
            if self.mtime is None:
                sys.exit(f"dhcpd.py: {self.path}: {e}")

    def pool_for(self, m):
        where = ipaddress.ip_address(m.giaddr if m.giaddr != "0.0.0.0" else self.conf["server"])
        for p in self.conf["pools"]:
            if where in ipaddress.ip_network(p["net"]):
                return p
        return None

    def address_for(self, pool, mac):
        table = self.leases.setdefault(pool["net"], {})
        if mac not in table:
            base = int(ipaddress.ip_network(pool["net"]).network_address)
            for n in range(pool["first"], pool["first"] + pool["count"]):
                ip = str(ipaddress.ip_address(base + n))
                if ip not in table.values():
                    table[mac] = ip
                    break
            else:
                return None
            self.save()
        return table[mac]

    def save(self):
        out = self.conf.get("leases")
        if out:
            flat = {mac: ip for t in self.leases.values() for mac, ip in t.items()}
            tmp = out + ".tmp"
            with open(tmp, "w") as f:
                json.dump(flat, f)
            os.replace(tmp, out)

    def reply(self, req, mtype, pool, yiaddr="0.0.0.0", **kw):
        net = ipaddress.ip_network(pool["net"])
        m = Message(op=BOOTREPLY, xid=req.xid, flags=req.flags, giaddr=req.giaddr,
                    chaddr=req.chaddr, yiaddr=yiaddr, siaddr=self.conf["server"],
                    ciaddr=req.ciaddr if mtype == ACK else "0.0.0.0")
        opts = m.options
        if mtype == NAK:
            opts[O_TYPE] = bytes([NAK])
            opts[O_SERVER] = socket.inet_aton(self.conf["server"])
            opts[O_MESSAGE] = b"address not available"
            m.order = [O_TYPE, O_SERVER, O_MESSAGE]
        else:
            # Not in the order a parser might hope for, and with padding in it.
            opts[O_MASK] = net.netmask.packed
            opts[O_TYPE] = bytes([mtype])
            opts[O_SERVER] = socket.inet_aton(kw.get("server", self.conf["server"]))
            opts[O_LEASE] = struct.pack("!I", pool["lease"])
            opts[O_ROUTER] = socket.inet_aton(kw.get("router", pool["router"]))
            opts[O_DNS] = socket.inet_aton(pool["dns"])
            opts[O_DOMAIN] = pool["domain"].encode()
            m.order = [O_MASK, O_TYPE, O_SERVER, O_LEASE, O_PAD, O_PAD, O_ROUTER, O_DNS, O_DOMAIN]
        return m

    def send(self, m, data=None):
        data = data if data is not None else m.pack()
        if m.giaddr != "0.0.0.0":
            self.sock.sendto(data, (m.giaddr, SERVER_PORT))
        else:
            to_client(self.sock, self.conf["iface"], m, data)

    def bogus(self, req, pool, which):
        """Replies a client must not take for the answer to `req`."""
        base = int(ipaddress.ip_network(pool["net"]).network_address)
        bad = lambda n: str(ipaddress.ip_address(base + n))
        faults = self.conf.get("faults", [])
        if which == "offer":
            if "wrong-xid" in faults:
                m = self.reply(req, OFFER, pool, bad(250), router=bad(250))
                m.xid ^= 0x00010000
                self.send(m)
            if "wrong-mac" in faults:
                m = self.reply(req, OFFER, pool, bad(251), router=bad(251))
                m.chaddr = req.chaddr[:-2] + f"{int(req.chaddr[-2:], 16) ^ 0x40:02x}"
                self.send(m)
            if "wrong-op" in faults:
                m = self.reply(req, OFFER, pool, bad(252), router=bad(252))
                m.op = BOOTREQUEST
                self.send(m)
            if "bad-cookie" in faults:
                m = self.reply(req, OFFER, pool, bad(253), router=bad(253))
                self.send(m, m.pack(cookie=b"\x63\x82\x53\x00"))
            if "truncated" in faults:
                # The lease-time option says 4 bytes and the message ends after 1.
                m = self.reply(req, OFFER, pool, bad(249), router=bad(249))
                raw = (bytes([O_TYPE, 1, OFFER, O_SERVER, 4]) + socket.inet_aton(self.conf["server"])
                       + bytes([O_MASK, 4, 255, 255, 255, 0, O_LEASE, 4, 0]))
                self.send(m, m.pack(pad_to=0, raw_options=raw))
        elif which == "ack" and "late-offer" in faults:
            self.send(self.reply(req, OFFER, pool, bad(248), router=bad(248)))

    def handle(self, data, addr):
        req = parse(data)
        if not req or req.op != BOOTREQUEST or req.type is None:
            return
        pool = self.pool_for(req)
        faults = self.conf.get("faults", [])
        print(f"{TYPE_NAME.get(req.type, req.type)} from {req.chaddr} via {addr[0]}"
              f"{' (relayed by ' + req.giaddr + ')' if req.giaddr != '0.0.0.0' else ''}", flush=True)
        if not pool or "silent" in faults:
            return
        if self.conf.get("delay"):
            time.sleep(self.conf["delay"])
        me = self.conf["server"]
        if req.type == DISCOVER:
            ip = self.address_for(pool, req.chaddr)
            if ip:
                self.bogus(req, pool, "offer")
                self.send(self.reply(req, OFFER, pool, ip))
        elif req.type == REQUEST:
            chosen = req.ip(O_SERVER)
            table = self.leases.setdefault(pool["net"], {})
            if chosen and chosen != me:         # the client took another server's offer
                if table.pop(req.chaddr, None):
                    self.save()
                return
            wanted = req.ip(O_REQUESTED) or req.ciaddr
            if "nak-once" in faults and req.chaddr not in self.naked:
                self.naked.add(req.chaddr)
                self.send(self.reply(req, NAK, pool))
            elif table.get(req.chaddr) == wanted:
                self.bogus(req, pool, "ack")
                self.send(self.reply(req, ACK, pool, wanted))
            else:
                self.send(self.reply(req, NAK, pool))
        elif req.type in (RELEASE, DECLINE):
            if self.leases.get(pool["net"], {}).pop(req.chaddr, None):
                self.save()

    def run(self):
        print(f"DHCP server {self.conf['server']} on {self.conf['iface']}", flush=True)
        while True:
            data, addr = self.sock.recvfrom(2048)
            self.reload()
            self.handle(data, addr)


# --- relay ----------------------------------------------------------------

def relay(iface, server):
    import select
    out = os.popen(f"ip -4 -o addr show dev {iface}").read().split()
    giaddr = out[out.index("inet") + 1].split("/")[0]
    down = udp_socket(iface, SERVER_PORT)                             # what clients broadcast
    up = udp_socket(iface, SERVER_PORT, addr=giaddr, device=False)    # what the server sends to giaddr
    print(f"relay on {iface}: giaddr {giaddr}, server {server}", flush=True)
    while True:
        for s in select.select([down, up], [], [])[0]:
            data, addr = s.recvfrom(2048)
            m = parse(data)
            if not m:
                continue
            if s is down and m.op == BOOTREQUEST:
                if m.hops >= 4:
                    continue
                b = bytearray(data)
                b[3] = m.hops + 1
                if m.giaddr == "0.0.0.0":
                    b[24:28] = socket.inet_aton(giaddr)
                up.sendto(bytes(b), (server, SERVER_PORT))
                print(f"-> server: {m!r}", flush=True)
            elif s is up and m.op == BOOTREPLY and m.giaddr == giaddr:
                to_client(down, iface, m, data)
                print(f"-> client: {m!r}", flush=True)


# --- client ---------------------------------------------------------------

def mac_of(iface):
    with open(f"/sys/class/net/{iface}/address") as f:
        return f.read().strip()


def client_once(sock, mac, flags, timeout=2.0):
    """One DISCOVER/OFFER/REQUEST/ACK exchange. Returns the ACK or None."""
    xid = int.from_bytes(os.urandom(4), "big")

    def ask(mtype, extra):
        opts = {O_TYPE: bytes([mtype]), **extra, O_PARAMS: bytes([O_MASK, O_ROUTER, O_DNS, O_DOMAIN])}
        sock.sendto(Message(xid=xid, flags=flags, chaddr=mac, options=opts).pack(), ("255.255.255.255", SERVER_PORT))
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            sock.settimeout(max(0.01, end - time.monotonic()))
            try:
                m = parse(sock.recvfrom(2048)[0])
            except OSError:
                break
            if m and m.op == BOOTREPLY and m.xid == xid and m.chaddr == mac:
                return m
        return None

    offer = ask(DISCOVER, {})
    if not offer or offer.type != OFFER:
        return None
    ack = ask(REQUEST, {O_REQUESTED: socket.inet_aton(offer.yiaddr), O_SERVER: offer.options[O_SERVER]})
    return ack if ack and ack.type == ACK else None


def client(iface, loop=None, broadcast=True):
    sock = udp_socket(iface, CLIENT_PORT)
    mac = mac_of(iface)
    flags = BROADCAST_FLAG if broadcast else 0
    while True:
        ack = client_once(sock, mac, flags)
        if ack:
            print(f"lease: {ack.yiaddr} mask {ack.ip(O_MASK)} router {ack.ip(O_ROUTER)} dns {ack.ip(O_DNS)} "
                  f"for {int.from_bytes(ack.options.get(O_LEASE, b''), 'big')} s from {ack.ip(O_SERVER)}", flush=True)
        else:
            print("no lease", flush=True)
        if loop is None:
            return 0 if ack else 1
        time.sleep(loop / 2)
        if ack:
            # A real client sends RELEASE by unicast from its address. This one
            # never configured the address, so it broadcasts.
            rel = Message(xid=int.from_bytes(os.urandom(4), "big"), chaddr=mac, ciaddr=ack.yiaddr,
                          options={O_TYPE: bytes([RELEASE]), O_SERVER: ack.options[O_SERVER]})
            sock.sendto(rel.pack(), ("255.255.255.255", SERVER_PORT))
        time.sleep(loop / 2)


def main(argv):
    if argv[:1] == ["serve"] and len(argv) == 2:
        Server(argv[1]).run()
    elif argv[:1] == ["relay"] and len(argv) == 3:
        relay(argv[1], argv[2])
    elif argv[:1] == ["client"] and len(argv) >= 2:
        loop = float(argv[argv.index("--loop") + 1]) if "--loop" in argv else None
        return client(argv[1], loop, "--no-broadcast" not in argv)
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
