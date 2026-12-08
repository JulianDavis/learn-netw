#!/usr/bin/env python3
"""A PPPoE access concentrator and client, in software, for lab 14.5.

PPPoE (RFC 2516) carries PPP over Ethernet. It has two stages. Discovery
(EtherType 0x8863) finds an access concentrator and opens a session:

    PADI  client -> broadcast     "any concentrator offering this service?"
    PADO  concentrator -> client  "me; my name is ..."
    PADR  client -> concentrator  "you, then"
    PADS  concentrator -> client  "session <id> is yours"
    PADT  either way              "the session is over"

Then the session stage (EtherType 0x8864) carries PPP frames, each a
2-byte protocol number and its payload, behind a PPPoE header that holds
the session ID: LCP (0xc021) to configure the link and agree on
authentication, PAP (0xc023) to authenticate, IPCP (0x8021) to agree on
addresses, and IPv4 (0x0021) for traffic.

    pppoe.py ac IFACE CONF.json       run a concentrator
    pppoe.py client IFACE CONF.json   run a client; it dials, sends one
                                      datagram, hangs up and dials again,
                                      so there is always an exchange to watch

Both ends are AF_PACKET programs: no pppd, no kernel PPP. CONF for both:

    {"ac_name": "lab-bras-01", "service": "internet", "session": 42,
     "username": "alice@isp", "password": "s3cr3t-in-the-clear",
     "ac_ip": "100.64.7.1", "client_ip": "100.64.9.33",
     "ac_magic": 305419896, "client_magic": 2596069104, "mru": 1492,
     "interval": 5}
"""
import hashlib
import hmac
import json
import os
import select
import socket
import struct
import sys
import time

DISCOVERY, SESSION = 0x8863, 0x8864
VER_TYPE = 0x11                         # version 1, type 1

PADI, PADO, PADR, PADS, PADT = 0x09, 0x07, 0x19, 0x65, 0xa7
TAG_END, TAG_SERVICE, TAG_AC_NAME, TAG_HOST_UNIQ, TAG_AC_COOKIE = 0x0000, 0x0101, 0x0102, 0x0103, 0x0104

LCP, PAP, IPCP, IPV4 = 0xc021, 0xc023, 0x8021, 0x0021
CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ, TERM_REQ, TERM_ACK, ECHO_REQ, ECHO_REP = 1, 2, 3, 4, 5, 6, 9, 10
PAP_REQ, PAP_ACK, PAP_NAK = 1, 2, 3
LCP_MRU, LCP_AUTH, LCP_MAGIC = 1, 3, 5
IPCP_ADDR = 3
BROADCAST = b"\xff\xff\xff\xff\xff\xff"
PORT = 4000                             # of the one datagram each way that crosses a session


def iface_mac(iface):
    with open(f"/sys/class/net/{iface}/address") as f:
        return bytes.fromhex(f.read().strip().replace(":", ""))


def tags(items):
    return b"".join(struct.pack("!HH", t, len(v)) + v for t, v in items)


def parse_tags(data):
    out, i = [], 0
    while i + 4 <= len(data):
        t, n = struct.unpack("!HH", data[i:i + 4])
        if t == TAG_END or i + 4 + n > len(data):
            break
        out.append((t, data[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def discovery(dst, src, code, session, items):
    body = tags(items)
    return (dst + src + struct.pack("!H", DISCOVERY)
            + struct.pack("!BBHH", VER_TYPE, code, session, len(body)) + body)


def ppp(dst, src, session, protocol, payload):
    """A session frame. The PPPoE length counts the PPP protocol field too."""
    body = struct.pack("!H", protocol) + payload
    return (dst + src + struct.pack("!H", SESSION)
            + struct.pack("!BBHH", VER_TYPE, 0x00, session, len(body)) + body)


def ctrl(code, ident, data=b""):
    """An LCP, PAP or IPCP packet: code, identifier, length, data."""
    return struct.pack("!BBH", code, ident, 4 + len(data)) + data


def option(kind, value):
    """An LCP or IPCP option: type, length (of all of it), value."""
    return struct.pack("!BB", kind, 2 + len(value)) + value


def options(data):
    """LCP or IPCP options as {type: value}."""
    out, i = {}, 0
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        if n < 2 or i + n > len(data):
            break
        out[t] = data[i + 2:i + n]
        i += n
    return out


def checksum(data):
    """The Internet checksum (RFC 1071) of an even number of bytes."""
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ipv4_udp(src, dst, sport, dport, data):
    """An IPv4 packet with one UDP datagram in it. The UDP checksum is 0,
    which over IPv4 means that the sender did not compute one."""
    datagram = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(datagram), 1, 0, 64, socket.IPPROTO_UDP, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + datagram


class Frame:
    """A parsed PPPoE frame, discovery or session. Needs 20 bytes."""

    def __init__(self, raw):
        self.raw = raw
        self.dst, self.src = raw[0:6], raw[6:12]
        self.ethertype = int.from_bytes(raw[12:14], "big")
        self.ver_type, self.code, self.session, self.length = struct.unpack("!BBHH", raw[14:20])
        self.body = raw[20:20 + self.length]            # what follows is Ethernet padding
        self.protocol = int.from_bytes(self.body[:2], "big") if self.ethertype == SESSION else None
        self.ppp = self.body[2:] if self.ethertype == SESSION else b""

    def tags(self):
        return dict(parse_tags(self.body))

    def control(self):
        """(code, identifier, data) of an LCP, PAP or IPCP packet, by its own
        length field. struct.error if there are not even four bytes."""
        code, ident, length = struct.unpack("!BBH", self.ppp[:4])
        return code, ident, self.ppp[4:length]

    def is_control(self, protocol, code=None):
        return (self.ethertype == SESSION and self.protocol == protocol and len(self.ppp) >= 4
                and (code is None or self.ppp[0] == code))


def recv_frame(sock, want=None, timeout=2.0):
    """The next PPPoE frame received (and passing `want(frame)`), or None."""
    end = time.monotonic() + timeout
    while True:
        left = end - time.monotonic()
        if left <= 0 or not select.select([sock], [], [], left)[0]:
            return None
        raw, addr = sock.recvfrom(2048)
        if addr[2] == socket.PACKET_OUTGOING or len(raw) < 20:
            continue
        if int.from_bytes(raw[12:14], "big") not in (DISCOVERY, SESSION):
            continue
        f = Frame(raw)
        if want is None or want(f):
            return f


def raw_socket(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))      # ETH_P_ALL
    s.bind((iface, 0))
    return s


# --- access concentrator --------------------------------------------------

class Concentrator:
    def __init__(self, iface, conf):
        self.sock = raw_socket(iface)
        self.me = iface_mac(iface)
        self.conf = conf
        self.session = conf["session"]
        self.secret = os.urandom(16)
        self.sessions = {}              # client MAC -> {"auth": bool}

    def cookie(self, mac):
        """AC-Cookie: a keyed hash of the client's address, as RFC 2516
        suggests. A PADR has to bring it back. That proves that the client
        receives frames at the address it sends from, and until then the
        concentrator has stored nothing about it."""
        return hmac.new(self.secret, mac, hashlib.sha256).digest()[:8]

    def send(self, cli, protocol, packet):
        self.sock.send(ppp(cli, self.me, self.session, protocol, packet))

    def run(self):
        print(f"PPPoE AC {self.conf['ac_name']}, service {self.conf['service']!r}", flush=True)
        while True:
            f = recv_frame(self.sock, timeout=30)
            if not f or f.src == self.me:
                continue
            try:
                if f.ethertype == DISCOVERY:
                    self.discovery(f)
                elif f.session == self.session and f.src in self.sessions:
                    self.session_frame(f, self.sessions[f.src])
            except (struct.error, IndexError):
                print(f"malformed frame from {f.src.hex(':')} ignored", flush=True)

    def discovery(self, f):
        conf, cli, t = self.conf, f.src, f.tags()
        service = [(TAG_SERVICE, conf["service"].encode())]
        uniq = [(TAG_HOST_UNIQ, t[TAG_HOST_UNIQ])] if TAG_HOST_UNIQ in t else []
        if f.code in (PADI, PADR) and t.get(TAG_SERVICE) not in (b"", conf["service"].encode()):
            print(f"{'PADI' if f.code == PADI else 'PADR'} from {cli.hex(':')} for a service "
                  f"we do not offer ignored", flush=True)     # an empty Service-Name means "any"
        elif f.code == PADI:
            self.sock.send(discovery(cli, self.me, PADO, 0, [(TAG_AC_NAME, conf["ac_name"].encode())] + service
                                     + uniq + [(TAG_AC_COOKIE, self.cookie(cli))]))
            print(f"PADI from {cli.hex(':')} -> PADO", flush=True)
        elif f.code == PADR:
            if not hmac.compare_digest(t.get(TAG_AC_COOKIE, b""), self.cookie(cli)):
                print(f"PADR from {cli.hex(':')} without our AC-Cookie ignored", flush=True)
                return
            self.sessions[cli] = {"auth": False}
            self.sock.send(discovery(cli, self.me, PADS, self.session, service + uniq))
            print(f"PADR from {cli.hex(':')} -> PADS session {self.session}", flush=True)
            # The link is there: open LCP from this side. We insist on PAP.
            self.send(cli, LCP, ctrl(CONF_REQ, 1, option(LCP_MRU, struct.pack("!H", 1492))
                                     + option(LCP_AUTH, struct.pack("!H", PAP))
                                     + option(LCP_MAGIC, struct.pack("!I", conf["ac_magic"]))))
        elif f.code == PADT and f.session == self.session:
            self.sessions.pop(cli, None)
            print(f"PADT from {cli.hex(':')}", flush=True)

    def session_frame(self, f, st):
        conf, cli = self.conf, f.src
        if f.protocol == IPV4:
            if st["auth"]:              # answer the one datagram a client sends
                self.send(cli, IPV4, ipv4_udp(conf["ac_ip"], conf["client_ip"], PORT, PORT, b"pong-over-ppp"))
            return
        code, ident, data = f.control()
        if f.protocol == LCP:
            if code == CONF_REQ:                        # whatever the client asks for is fine
                self.send(cli, LCP, ctrl(CONF_ACK, ident, data))
            elif code == ECHO_REQ:                      # the answer carries our magic number
                self.send(cli, LCP, ctrl(ECHO_REP, ident, struct.pack("!I", conf["ac_magic"]) + data[4:]))
            elif code == TERM_REQ:
                self.send(cli, LCP, ctrl(TERM_ACK, ident))
                self.sessions.pop(cli, None)
        elif f.protocol == PAP and code == PAP_REQ:
            n = data[0]
            user, m = data[1:1 + n], data[1 + n]
            password = data[2 + n:2 + n + m]
            ok = user == conf["username"].encode() and password == conf["password"].encode()
            st["auth"] = ok
            message = b"welcome" if ok else b"no"
            self.send(cli, PAP, ctrl(PAP_ACK if ok else PAP_NAK, ident, bytes([len(message)]) + message))
            print(f"PAP: user {user.decode(errors='replace')!r} password {password.decode(errors='replace')!r}: "
                  f"{'ACK' if ok else 'NAK'}", flush=True)
            if ok:                                      # authenticated: now the network layer, our address first
                self.send(cli, IPCP, ctrl(CONF_REQ, 1, option(IPCP_ADDR, socket.inet_aton(conf["ac_ip"]))))
        elif f.protocol == IPCP and st["auth"] and code == CONF_REQ:
            want = socket.inet_aton(conf["client_ip"])
            if options(data).get(IPCP_ADDR) == want:
                self.send(cli, IPCP, ctrl(CONF_ACK, ident, data))
            else:                                       # not that address: use this one
                self.send(cli, IPCP, ctrl(CONF_NAK, ident, option(IPCP_ADDR, want)))


# --- client ----------------------------------------------------------------

def run_client(iface, conf):
    s = raw_socket(iface)
    me = iface_mac(iface)
    while True:
        try:
            print(dial(s, me, conf), flush=True)
        except (OSError, struct.error, IndexError) as e:
            print(f"client: {e}", flush=True)
        time.sleep(conf.get("interval", 5))


def dial(s, me, conf):
    """One whole session, from PADI to PADT. Returns a line for the log."""
    service = [(TAG_SERVICE, conf["service"].encode())]
    uniq = os.urandom(4)                # tells our PADO and PADS from another client's

    def mine(code):
        return lambda f: f.ethertype == DISCOVERY and f.code == code and f.tags().get(TAG_HOST_UNIQ) == uniq

    s.send(discovery(BROADCAST, me, PADI, 0, service + [(TAG_HOST_UNIQ, uniq)]))
    pado = recv_frame(s, mine(PADO), timeout=3)
    if not pado:
        return "no PADO"
    ac, offered = pado.src, pado.tags()
    cookie = [(TAG_AC_COOKIE, offered[TAG_AC_COOKIE])] if TAG_AC_COOKIE in offered else []
    s.send(discovery(ac, me, PADR, 0, service + [(TAG_HOST_UNIQ, uniq)] + cookie))
    pads = recv_frame(s, lambda f: mine(PADS)(f) and f.src == ac, timeout=3)
    if not pads:
        return "no PADS"
    session = pads.session

    def send(protocol, packet):
        s.send(ppp(ac, me, session, protocol, packet))

    def wait(protocol, code=None, timeout=3.0):
        return recv_frame(s, lambda f: f.src == ac and f.session == session and f.is_control(protocol, code),
                          timeout=timeout)

    def negotiate(protocol, request, on_nak):
        """Send our Configure-Request and acknowledge the peer's, until both
        directions are agreed. Returns the options the peer acknowledged."""
        ident, ours, theirs = 1, None, False
        send(protocol, ctrl(CONF_REQ, ident, request))
        end = time.monotonic() + 4
        while (ours is None or not theirs) and time.monotonic() < end:
            f = wait(protocol, timeout=1)
            if not f:
                continue
            code, peer_ident, data = f.control()
            if code == CONF_REQ:
                send(protocol, ctrl(CONF_ACK, peer_ident, data))
                theirs = True
            elif code == CONF_ACK and peer_ident == ident:
                ours = data
            elif code == CONF_NAK and peer_ident == ident:
                ident, request = ident + 1, on_nak(data)
                send(protocol, ctrl(CONF_REQ, ident, request))
        return ours if theirs else None

    # LCP: we ask for an MRU and a magic number; the AC asks for PAP.
    lcp = option(LCP_MRU, struct.pack("!H", conf.get("mru", 1492))) \
        + option(LCP_MAGIC, struct.pack("!I", conf["client_magic"]))
    if negotiate(LCP, lcp, lambda data: data) is None:
        return "LCP did not come up"

    # PAP: the user name and the password, as they are.
    user, password = conf["username"].encode(), conf["password"].encode()
    send(PAP, ctrl(PAP_REQ, 1, bytes([len(user)]) + user + bytes([len(password)]) + password))
    answer = recv_frame(s, lambda f: f.src == ac and f.session == session and f.is_control(PAP), timeout=3)
    if not answer or answer.control()[0] != PAP_ACK:
        return "PAP: not accepted"

    # IPCP: we ask for 0.0.0.0, which means "tell me"; the Nak carries our address.
    got = negotiate(IPCP, option(IPCP_ADDR, socket.inet_aton("0.0.0.0")), lambda data: data)
    address = options(got or b"").get(IPCP_ADDR)
    if not address:
        return "IPCP did not come up"

    # The link is up: a keepalive, one datagram each way, and down again.
    send(LCP, ctrl(ECHO_REQ, 1, struct.pack("!I", conf["client_magic"])))
    wait(LCP, ECHO_REP, timeout=2)
    send(IPV4, ipv4_udp(socket.inet_ntoa(address), conf["ac_ip"], PORT, PORT, b"ping-over-ppp"))
    recv_frame(s, lambda f: f.src == ac and f.session == session and f.protocol == IPV4, timeout=1)
    time.sleep(0.2)
    send(LCP, ctrl(TERM_REQ, 2))
    wait(LCP, TERM_ACK, timeout=1)
    s.send(discovery(ac, me, PADT, session, []))
    return f"session {session}: up as {socket.inet_ntoa(address)}, and down again"


def main(argv):
    if len(argv) != 3 or argv[0] not in ("ac", "client"):
        sys.exit(__doc__)
    with open(argv[2]) as f:
        conf = json.load(f)
    if argv[0] == "ac":
        Concentrator(argv[1], conf).run()
    else:
        run_client(argv[1], conf)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        pass
