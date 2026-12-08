#!/usr/bin/env python3
"""A PPPoE access concentrator and client, in software, for lab 14.5.

PPPoE (RFC 2516) carries PPP over Ethernet. It has two stages. Discovery
(EtherType 0x8863) finds an access concentrator and opens a session:

    PADI  client -> broadcast   "any concentrator offering this service?"
    PADO  concentrator -> client "me; my name is ..."
    PADR  client -> concentrator "you, then"
    PADS  concentrator -> client "session <id> is yours"
    PADT  either way            "tear the session down"

Then the session stage (EtherType 0x8864) carries PPP frames, each a
2-byte protocol number and its payload, inside a PPPoE header that holds
the session ID: LCP (0xc021) to configure the link and agree on
authentication, PAP (0xc023) to authenticate, IPCP (0x8021) to get an
address, and IPv4 (0x0021) for traffic.

    pppoe.py ac IFACE CONF.json       run a concentrator
    pppoe.py client IFACE CONF.json   run a client; loops, so there is
                                      always an exchange to watch

CONF for both sides:

    {"ac_name": "lab-bras-01", "service": "internet", "session": 42,
     "username": "alice@isp", "password": "s3cr3t-in-the-clear",
     "ac_ip": "10.14.45.1", "client_ip": "10.14.45.33",
     "ac_magic": 305419896, "client_magic": 2596069104, "mru": 1492,
     "interval": 5}
"""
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


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def iface_mac(iface):
    with open(f"/sys/class/net/{iface}/address") as f:
        return mac_bytes(f.read().strip())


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
    body = struct.pack("!H", protocol) + payload
    return (dst + src + struct.pack("!H", SESSION)
            + struct.pack("!BBHH", VER_TYPE, 0x00, session, len(body)) + body)


def ctrl(code, ident, data=b""):
    """An LCP/PAP/IPCP control packet: code, id, length, data."""
    return struct.pack("!BBH", code, ident, 4 + len(data)) + data


def options(data):
    """LCP/IPCP options as {type: value}."""
    out, i = {}, 0
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        if n < 2 or i + n > len(data):
            break
        out[t] = data[i + 2:i + n]
        i += n
    return out


class Frame:
    """A parsed PPPoE frame, discovery or session."""

    def __init__(self, raw):
        self.raw = raw
        self.dst, self.src = raw[0:6], raw[6:12]
        self.ethertype = int.from_bytes(raw[12:14], "big")
        self.ver_type, self.code, self.session, self.length = struct.unpack("!BBHH", raw[14:20])
        self.body = raw[20:20 + self.length]
        self.protocol = int.from_bytes(self.body[:2], "big") if self.ethertype == SESSION else None
        self.ppp = self.body[2:] if self.ethertype == SESSION else b""

    def control(self):
        """(code, id, data) of the LCP/PAP/IPCP packet, honouring its own length."""
        code, ident, length = struct.unpack("!BBH", self.ppp[:4])
        return code, ident, self.ppp[4:length]


def recv_frame(sock, ethertype=None, want=None, timeout=2.0):
    """Next frame (optionally of `ethertype`, and passing `want(frame)`), or None."""
    end = time.monotonic() + timeout
    while True:
        left = end - time.monotonic()
        if left <= 0 or not select.select([sock], [], [], left)[0]:
            return None
        raw, addr = sock.recvfrom(2048)
        if addr[2] == socket.PACKET_OUTGOING or len(raw) < 20:
            continue
        et = int.from_bytes(raw[12:14], "big")
        if et not in (DISCOVERY, SESSION) or (ethertype and et != ethertype):
            continue
        f = Frame(raw)
        if want is None or want(f):
            return f


def raw_socket(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((iface, 0))
    return s


# --- access concentrator --------------------------------------------------

def run_ac(iface, conf):
    s = raw_socket(iface)
    me = iface_mac(iface)
    ac_name = conf["ac_name"].encode()
    service = conf["service"].encode()
    session = conf["session"]
    sessions = {}                       # client MAC -> dict(authok, ...)
    print(f"PPPoE AC {conf['ac_name']} on {iface}, service {conf['service']}", flush=True)
    while True:
        f = recv_frame(s, timeout=30)
        if not f or f.src == me:
            continue
        cli = f.src
        if f.ethertype == DISCOVERY:
            t = dict(parse_tags(f.body))
            if f.code == PADI:
                items = [(TAG_AC_NAME, ac_name), (TAG_SERVICE, service)]
                if TAG_HOST_UNIQ in t:
                    items.append((TAG_HOST_UNIQ, t[TAG_HOST_UNIQ]))
                items.append((TAG_AC_COOKIE, os.urandom(8)))
                s.send(discovery(cli, me, PADO, 0, items))
                print(f"PADI from {f.src.hex(':')} -> PADO", flush=True)
            elif f.code == PADR:
                sessions[cli] = {"auth": False}
                items = [(TAG_SERVICE, service)]
                if TAG_HOST_UNIQ in t:
                    items.append((TAG_HOST_UNIQ, t[TAG_HOST_UNIQ]))
                s.send(discovery(cli, me, PADS, session, items))
                # Open our side of LCP straight away.
                opt = struct.pack("!BBH", LCP_AUTH, 4, PAP) + struct.pack("!BBI", LCP_MAGIC, 6, conf["ac_magic"])
                s.send(ppp(cli, me, session, LCP, ctrl(CONF_REQ, 1, opt)))
                print(f"PADR from {f.src.hex(':')} -> PADS session {session}", flush=True)
            elif f.code == PADT:
                sessions.pop(cli, None)
                print(f"PADT from {f.src.hex(':')}", flush=True)
            continue

        if f.ethertype != SESSION or f.session != session or cli not in sessions:
            continue
        st = sessions[cli]
        code, ident, data = f.control()
        if f.protocol == LCP:
            if code == CONF_REQ:                        # accept whatever the client asks
                s.send(ppp(cli, me, session, LCP, ctrl(CONF_ACK, ident, data)))
            elif code == ECHO_REQ:
                s.send(ppp(cli, me, session, LCP, ctrl(ECHO_REP, ident,
                                                       struct.pack("!I", conf["ac_magic"]) + data[4:])))
            elif code == TERM_REQ:
                s.send(ppp(cli, me, session, LCP, ctrl(TERM_ACK, ident, data)))
                sessions.pop(cli, None)
        elif f.protocol == PAP and code == PAP_REQ:
            i = data[0]
            user = data[1:1 + i]
            plen = data[1 + i]
            password = data[2 + i:2 + i + plen]
            ok = user.decode(errors="replace") == conf["username"] and password.decode(errors="replace") == conf["password"]
            st["auth"] = ok
            msg = b"\x02OK" if ok else b"\x04fail"
            s.send(ppp(cli, me, session, PAP, ctrl(PAP_ACK if ok else PAP_NAK, ident, msg)))
            print(f"PAP from {user.decode(errors='replace')!r} password {password.decode(errors='replace')!r}: "
                  f"{'ACK' if ok else 'NAK'}", flush=True)
        elif f.protocol == IPCP:
            opt = options(data)
            if code == CONF_REQ:
                want = socket.inet_aton(conf["client_ip"])
                if opt.get(IPCP_ADDR) != want:                  # steer the client to its address
                    s.send(ppp(cli, me, session, IPCP, ctrl(CONF_NAK, ident,
                                                            struct.pack("!BB", IPCP_ADDR, 6) + want)))
                else:
                    s.send(ppp(cli, me, session, IPCP, ctrl(CONF_ACK, ident, data)))
                    s.send(ppp(cli, me, session, IPCP, ctrl(CONF_REQ, 1,
                                                           struct.pack("!BB", IPCP_ADDR, 6) + socket.inet_aton(conf["ac_ip"]))))


# --- client ----------------------------------------------------------------

def run_client(iface, conf):
    s = raw_socket(iface)
    me = iface_mac(iface)
    service = conf["service"].encode()
    host_uniq = os.urandom(4)
    while True:
        try:
            session_once(s, me, iface, conf, service, host_uniq)
        except OSError as e:
            print(f"client: {e}", flush=True)
        time.sleep(conf.get("interval", 5))


def session_once(s, me, iface, conf, service, host_uniq):
    mru = conf.get("mru", 1492)
    # Discovery.
    s.send(discovery(BROADCAST, me, PADI, 0, [(TAG_SERVICE, service), (TAG_HOST_UNIQ, host_uniq)]))
    pado = recv_frame(s, DISCOVERY, lambda f: f.code == PADO, timeout=3)
    if not pado:
        print("no PADO", flush=True)
        return
    ac = pado.src
    ac_name = dict(parse_tags(pado.body)).get(TAG_AC_NAME, b"").decode(errors="replace")
    s.send(discovery(ac, me, PADR, 0, [(TAG_SERVICE, service), (TAG_HOST_UNIQ, host_uniq)]))
    pads = recv_frame(s, DISCOVERY, lambda f: f.code == PADS, timeout=3)
    if not pads:
        print("no PADS", flush=True)
        return
    session = pads.session
    print(f"session {session} with {ac_name} ({ac.hex(':')})", flush=True)

    def send(proto, packet):
        s.send(ppp(ac, me, session, proto, packet))

    def wait(proto, code, timeout=2.0):
        f = recv_frame(s, SESSION, lambda f: f.session == session and f.protocol == proto
                       and f.control()[0] == code, timeout=timeout)
        return f

    # LCP: our Configure-Request, and acknowledge the AC's.
    opt = struct.pack("!BBH", LCP_MRU, 4, mru) + struct.pack("!BBI", LCP_MAGIC, 6, conf["client_magic"])
    send(LCP, ctrl(CONF_REQ, 1, opt))
    up = {"ours": False, "theirs": False}
    end = time.monotonic() + 3
    while not (up["ours"] and up["theirs"]) and time.monotonic() < end:
        f = recv_frame(s, SESSION, lambda f: f.session == session and f.protocol == LCP, timeout=1)
        if not f:
            continue
        code, ident, data = f.control()
        if code == CONF_ACK:
            up["ours"] = True
        elif code == CONF_REQ:
            send(LCP, ctrl(CONF_ACK, ident, data))      # the AC asked for PAP; fine
            up["theirs"] = True
    if not (up["ours"] and up["theirs"]):
        print("LCP did not come up", flush=True)
        return

    # PAP: the username and password, in the clear.
    user, password = conf["username"].encode(), conf["password"].encode()
    send(PAP, ctrl(PAP_REQ, 1, bytes([len(user)]) + user + bytes([len(password)]) + password))
    if not wait(PAP, PAP_ACK, timeout=3):
        print("PAP rejected", flush=True)
        return

    # IPCP: ask for nothing, be told our address, ask for it, be acknowledged.
    send(IPCP, ctrl(CONF_REQ, 1, struct.pack("!BB", IPCP_ADDR, 6) + socket.inet_aton("0.0.0.0")))
    nak = wait(IPCP, CONF_NAK, timeout=3)
    if not nak:
        print("no IPCP offer", flush=True)
        return
    ip = options(nak.control()[2]).get(IPCP_ADDR, b"")
    send(IPCP, ctrl(CONF_REQ, 2, struct.pack("!BB", IPCP_ADDR, 6) + ip))
    if not wait(IPCP, CONF_ACK, timeout=3):
        print("IPCP not acknowledged", flush=True)
        return
    f = recv_frame(s, SESSION, lambda f: f.session == session and f.protocol == IPCP
                   and f.control()[0] == CONF_REQ, timeout=2)
    if f:
        send(IPCP, ctrl(CONF_ACK, f.control()[1], f.control()[2]))
    print(f"up: {socket.inet_ntoa(ip)}", flush=True)

    # A keepalive and a little traffic, then tear it down.
    send(LCP, ctrl(ECHO_REQ, 2, struct.pack("!I", conf["client_magic"])))
    wait(LCP, ECHO_REP, timeout=2)
    send(IPV4, bytes.fromhex("450000230001000040117c" "a0") + socket.inet_aton(conf["client_ip"])
         + socket.inet_aton(conf["ac_ip"]) + struct.pack("!HHHH", 4000, 4000, 15, 0) + b"ping-over-ppp")
    time.sleep(0.3)
    send(LCP, ctrl(TERM_REQ, 3, b"done"))
    wait(LCP, TERM_ACK, timeout=1)
    s.send(discovery(ac, me, PADT, session, []))


def main(argv):
    if argv[:1] == ["ac"] and len(argv) == 3:
        with open(argv[2]) as f:
            run_ac(argv[1], json.load(f))
    elif argv[:1] == ["client"] and len(argv) == 3:
        with open(argv[2]) as f:
            run_client(argv[1], json.load(f))
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
