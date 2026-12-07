#!/usr/bin/env python3
"""The connection tracking table of the namespace this runs in, over ctnetlink.

    ct.py list      one line per tracked connection (IPv4)
    ct.py flush     delete every entry

A stand-in for `conntrack -L` and `conntrack -F` where the conntrack tool is
not installed. Each line shows the two tuples of an entry: the packet as it
was first seen, and what a reply to it looks like. With NAT the two differ.
"""
import socket
import struct
import sys

NETLINK_NETFILTER = 12
NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_GET, IPCTNL_MSG_CT_DELETE = 1, 2
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 0x1, 0x4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_STATUS, CTA_TIMEOUT, CTA_MARK = 1, 2, 3, 7, 8
CTA_TUPLE_IP, CTA_TUPLE_PROTO = 1, 2
CTA_IP_V4_SRC, CTA_IP_V4_DST = 1, 2
CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT = 1, 2, 3
CTA_PROTO_ICMP_ID, CTA_PROTO_ICMP_TYPE = 4, 5
IPS_SEEN_REPLY, IPS_ASSURED, IPS_SRC_NAT, IPS_DST_NAT = 0x2, 0x4, 0x10, 0x20
PROTOS = {1: "icmp", 6: "tcp", 17: "udp"}


def attrs(data):
    """Netlink attributes of `data` as {type: payload}. The nested flag is dropped."""
    out, off = {}, 0
    while off + 4 <= len(data):
        length, kind = struct.unpack_from("HH", data, off)
        if length < 4:
            break
        out[kind & 0x7FFF] = data[off + 4:off + length]
        off += (length + 3) & ~3
    return out


def request(sock, msg_type, flags):
    """Send one ctnetlink request; yield the payload of every answer message."""
    body = struct.pack("BBH", socket.AF_INET, 0, 0)         # struct nfgenmsg
    kind = NFNL_SUBSYS_CTNETLINK << 8 | msg_type
    sock.send(struct.pack("IHHII", 16 + len(body), kind, NLM_F_REQUEST | flags, 1, 0) + body)
    while True:
        data = sock.recv(1 << 17)
        off = 0
        while off + 16 <= len(data):
            length, kind, _, _, _ = struct.unpack_from("IHHII", data, off)
            payload = data[off + 16:off + length]
            if kind == NLMSG_DONE:
                return
            if kind == NLMSG_ERROR:
                err = -struct.unpack_from("i", payload)[0]
                if err:
                    raise OSError(err, "ctnetlink request failed")
                return
            yield payload
            off += (length + 3) & ~3


def tuple_text(data):
    t = attrs(data)
    ip, proto = attrs(t.get(CTA_TUPLE_IP, b"")), attrs(t.get(CTA_TUPLE_PROTO, b""))
    if CTA_IP_V4_SRC not in ip:
        return None, ""
    num = proto.get(CTA_PROTO_NUM, b"\0")[0]
    text = f"src={socket.inet_ntoa(ip[CTA_IP_V4_SRC])} dst={socket.inet_ntoa(ip[CTA_IP_V4_DST])}"
    if CTA_PROTO_SRC_PORT in proto:
        text += (f" sport={struct.unpack('!H', proto[CTA_PROTO_SRC_PORT])[0]}"
                 f" dport={struct.unpack('!H', proto[CTA_PROTO_DST_PORT])[0]}")
    elif CTA_PROTO_ICMP_ID in proto:
        text += f" type={proto[CTA_PROTO_ICMP_TYPE][0]} id={struct.unpack('!H', proto[CTA_PROTO_ICMP_ID])[0]}"
    return num, text


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("list", "flush"):
        sys.exit(__doc__)
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    sock.bind((0, 0))
    if sys.argv[1] == "flush":
        for _ in request(sock, IPCTNL_MSG_CT_DELETE, NLM_F_ACK):
            pass
        return
    for payload in request(sock, IPCTNL_MSG_CT_GET, NLM_F_DUMP):
        a = attrs(payload[4:])
        num, orig = tuple_text(a.get(CTA_TUPLE_ORIG, b""))
        _, reply = tuple_text(a.get(CTA_TUPLE_REPLY, b""))
        if num is None:
            continue
        status = struct.unpack("!I", a[CTA_STATUS])[0] if CTA_STATUS in a else 0
        timeout = struct.unpack("!I", a[CTA_TIMEOUT])[0] if CTA_TIMEOUT in a else 0
        flags = [name for bit, name in ((IPS_SEEN_REPLY, ""), (IPS_ASSURED, "ASSURED"),
                                        (IPS_SRC_NAT, "SNAT"), (IPS_DST_NAT, "DNAT")) if status & bit and name]
        if not status & IPS_SEEN_REPLY:
            flags.insert(0, "UNREPLIED")
        print(f"{PROTOS.get(num, num):<4} {timeout:>6} {orig}  |  reply {reply}  {' '.join(flags)}".rstrip())


if __name__ == "__main__":
    main()
