#!/usr/bin/env python3
"""A small subset of wg(8), for building labs on systems without wireguard-tools.

    wg.py genkey                      a new private key (base64)
    wg.py pubkey < PRIVATE            the public key that belongs to it
    wg.py set DEV [listen-port N] [fwmark N] [private-key FILE]
                  [peer KEY [remove] [endpoint IP:PORT] [persistent-keepalive N]
                            [allowed-ips NET[,NET]...]]...
    wg.py show DEV                    the device and its peers
    wg.py show DEV dump               the same, tab-separated, as `wg show DEV dump`

The arguments mean what they mean to wg(8); `private-key /dev/stdin` works.
It talks to the kernel the way wg does: generic netlink, family "wireguard"
(include/uapi/linux/wireguard.h). Run it inside the namespace that holds DEV.
"""
import base64
import ipaddress
import os
import socket
import struct
import sys
import time

NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 1, 4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME = 16, 3, 1, 2
NESTED = 0x8000

WG_CMD_GET_DEVICE, WG_CMD_SET_DEVICE = 0, 1
(DEV_IFINDEX, DEV_IFNAME, DEV_PRIVATE_KEY, DEV_PUBLIC_KEY, DEV_FLAGS, DEV_LISTEN_PORT,
 DEV_FWMARK, DEV_PEERS) = range(1, 9)
(PEER_PUBLIC_KEY, PEER_PRESHARED_KEY, PEER_FLAGS, PEER_ENDPOINT, PEER_KEEPALIVE,
 PEER_LAST_HANDSHAKE, PEER_RX, PEER_TX, PEER_ALLOWEDIPS) = range(1, 10)
AIP_FAMILY, AIP_ADDR, AIP_CIDR = 1, 2, 3
PEER_F_REMOVE_ME, PEER_F_REPLACE_ALLOWEDIPS = 1, 2

# --- Curve25519 (RFC 7748), for genkey/pubkey -------------------------------

P = 2 ** 255 - 19


def x25519(scalar, u=9):
    k = bytearray(scalar)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def genkey():
    k = bytearray(os.urandom(32))
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    return bytes(k)


def b64(key):
    return base64.b64encode(key).decode()


def unb64(text):
    key = base64.b64decode(text.strip(), validate=True)
    if len(key) != 32:
        raise ValueError("a key is 32 bytes, 44 characters of base64")
    return key


# --- netlink -----------------------------------------------------------------

def attr(kind, data):
    n = 4 + len(data)
    return struct.pack("HH", n, kind) + data + b"\0" * (-n % 4)


def attrs(data):
    """Yield (type, value) for each attribute in `data`."""
    off = 0
    while off + 4 <= len(data):
        n, kind = struct.unpack_from("HH", data, off)
        if n < 4:
            break
        yield kind & 0x3FFF, data[off + 4:off + n]
        off += (n + 3) & ~3


class Genl:
    def __init__(self, family):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)   # NETLINK_GENERIC
        self.sock.bind((0, 0))
        self.seq = 0
        reply = self.request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1,
                             attr(CTRL_ATTR_FAMILY_NAME, family.encode() + b"\0"), NLM_F_ACK)
        ids = [v for msg in reply for k, v in attrs(msg) if k == CTRL_ATTR_FAMILY_ID]
        if not ids:
            raise OSError(f"no generic netlink family {family!r}: is the module loaded?")
        self.family = struct.unpack("H", ids[0])[0]

    def request(self, kind, cmd, version, payload, flags):
        """Send one request; return the payloads (after the genl header) of the replies."""
        self.seq += 1
        body = struct.pack("BBH", cmd, version, 0) + payload
        self.sock.send(struct.pack("IHHII", 16 + len(body), kind, NLM_F_REQUEST | flags, self.seq, 0) + body)
        out = []
        while True:
            data = self.sock.recv(1 << 17)
            off = 0
            while off + 16 <= len(data):
                n, mtype, mflags, seq, _ = struct.unpack_from("IHHII", data, off)
                msg = data[off + 16:off + n]
                off += (n + 3) & ~3
                if mtype == NLMSG_ERROR:
                    err = struct.unpack_from("i", msg)[0]
                    if err:
                        raise OSError(-err, os.strerror(-err))
                    return out
                if mtype == NLMSG_DONE:
                    return out
                out.append(msg[4:])


def device(g, dev):
    """The device and its peers as a dict."""
    d = {"peers": {}}
    for msg in g.request(g.family, WG_CMD_GET_DEVICE, 1, attr(DEV_IFNAME, dev.encode() + b"\0"), NLM_F_DUMP):
        for k, v in attrs(msg):
            if k == DEV_PRIVATE_KEY:
                d["private_key"] = v
            elif k == DEV_PUBLIC_KEY:
                d["public_key"] = v
            elif k == DEV_LISTEN_PORT:
                d["listen_port"] = struct.unpack("H", v)[0]
            elif k == DEV_FWMARK:
                d["fwmark"] = struct.unpack("I", v)[0]
            elif k == DEV_PEERS:
                for _, pdata in attrs(v):
                    fields = dict(attrs(pdata))
                    p = d["peers"].setdefault(fields.get(PEER_PUBLIC_KEY), {"allowed_ips": []})
                    if PEER_ENDPOINT in fields:
                        e = fields[PEER_ENDPOINT]
                        fam, port = struct.unpack_from("=HH", e)[0], struct.unpack_from("!H", e, 2)[0]
                        if fam == socket.AF_INET:
                            p["endpoint"] = f"{socket.inet_ntoa(e[4:8])}:{port}"
                        elif fam == socket.AF_INET6:
                            p["endpoint"] = f"[{socket.inet_ntop(socket.AF_INET6, e[8:24])}]:{port}"
                    if PEER_KEEPALIVE in fields:
                        p["keepalive"] = struct.unpack("H", fields[PEER_KEEPALIVE])[0]
                    if PEER_LAST_HANDSHAKE in fields:
                        p["handshake"] = struct.unpack_from("q", fields[PEER_LAST_HANDSHAKE])[0]
                    if PEER_RX in fields:
                        p["rx"] = struct.unpack("Q", fields[PEER_RX])[0]
                    if PEER_TX in fields:
                        p["tx"] = struct.unpack("Q", fields[PEER_TX])[0]
                    for _, adata in attrs(fields.get(PEER_ALLOWEDIPS, b"")):
                        a = dict(attrs(adata))
                        fam = socket.AF_INET if len(a[AIP_ADDR]) == 4 else socket.AF_INET6
                        p["allowed_ips"].append(f"{socket.inet_ntop(fam, a[AIP_ADDR])}/{a[AIP_CIDR][0]}")
    return d


def cmd_set(g, dev, words):
    payload = attr(DEV_IFNAME, dev.encode() + b"\0")
    peers, cur = [], None
    it = iter(words)
    for w in it:
        if w == "remove" and cur is not None:
            cur["flags"] |= PEER_F_REMOVE_ME
            continue
        try:
            val = next(it)
        except StopIteration:
            sys.exit(f"wg.py: {w} needs a value")
        if w == "peer":
            cur = {"key": unb64(val), "flags": 0, "extra": b""}
            peers.append(cur)
        elif w == "listen-port":
            payload += attr(DEV_LISTEN_PORT, struct.pack("H", int(val)))
        elif w == "fwmark":
            payload += attr(DEV_FWMARK, struct.pack("I", 0 if val == "off" else int(val, 0)))
        elif w == "private-key":
            with open(val) as f:
                payload += attr(DEV_PRIVATE_KEY, unb64(f.read()))
        elif cur is None:
            sys.exit(f"wg.py: {w} before any peer")
        elif w == "endpoint":
            host, _, port = val.rpartition(":")
            cur["extra"] += attr(PEER_ENDPOINT, struct.pack("=H", socket.AF_INET) + struct.pack("!H", int(port))
                                 + socket.inet_aton(host) + b"\0" * 8)
        elif w == "persistent-keepalive":
            cur["extra"] += attr(PEER_KEEPALIVE, struct.pack("H", 0 if val == "off" else int(val)))
        elif w == "allowed-ips":
            cur["flags"] |= PEER_F_REPLACE_ALLOWEDIPS
            items = b""
            for text in filter(None, val.split(",")):
                n = ipaddress.ip_network(text.strip(), strict=False)
                fam = socket.AF_INET if n.version == 4 else socket.AF_INET6
                items += attr(NESTED, attr(AIP_FAMILY, struct.pack("H", fam))
                              + attr(AIP_ADDR, n.network_address.packed)
                              + attr(AIP_CIDR, bytes([n.prefixlen])))
            cur["extra"] += attr(PEER_ALLOWEDIPS | NESTED, items)
        else:
            sys.exit(f"wg.py: unknown word {w!r}")
    if peers:
        payload += attr(DEV_PEERS | NESTED, b"".join(
            attr(NESTED, attr(PEER_PUBLIC_KEY, p["key"]) + attr(PEER_FLAGS, struct.pack("I", p["flags"])) + p["extra"])
            for p in peers))
    g.request(g.family, WG_CMD_SET_DEVICE, 1, payload, NLM_F_ACK)


def cmd_show(g, dev, dump):
    d = device(g, dev)
    if dump:
        print("\t".join([b64(d["private_key"]) if d.get("private_key") else "(none)",
                         b64(d["public_key"]) if d.get("public_key") else "(none)",
                         str(d.get("listen_port", 0)), hex(d["fwmark"]) if d.get("fwmark") else "off"]))
        for key, p in d["peers"].items():
            print("\t".join([b64(key), "(none)", p.get("endpoint", "(none)"),
                             ",".join(p["allowed_ips"]) or "(none)", str(p.get("handshake", 0)),
                             str(p.get("rx", 0)), str(p.get("tx", 0)), str(p.get("keepalive") or "off")]))
        return
    print(f"interface: {dev}")
    if d.get("public_key"):
        print(f"  public key: {b64(d['public_key'])}\n  private key: (hidden)")
    print(f"  listening port: {d.get('listen_port', 0)}")
    if d.get("fwmark"):
        print(f"  fwmark: {d['fwmark']:#x}")
    for key, p in d["peers"].items():
        print(f"\npeer: {b64(key)}")
        if "endpoint" in p:
            print(f"  endpoint: {p['endpoint']}")
        print(f"  allowed ips: {', '.join(p['allowed_ips']) or '(none)'}")
        if p.get("handshake"):
            print(f"  latest handshake: {int(time.time()) - p['handshake']} seconds ago")
        if p.get("rx") or p.get("tx"):
            print(f"  transfer: {p.get('rx', 0)} B received, {p.get('tx', 0)} B sent")
        if p.get("keepalive"):
            print(f"  persistent keepalive: every {p['keepalive']} seconds")


def main(argv):
    if argv[:1] == ["genkey"]:
        print(b64(genkey()))
    elif argv[:1] == ["pubkey"]:
        print(b64(x25519(unb64(sys.stdin.read()))))
    elif argv[:1] == ["set"] and len(argv) >= 2:
        cmd_set(Genl("wireguard"), argv[1], argv[2:])
    elif argv[:1] == ["show"] and len(argv) >= 2:
        cmd_show(Genl("wireguard"), argv[1], argv[2:] == ["dump"])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError) as e:
        sys.exit(f"wg.py: {e}")
