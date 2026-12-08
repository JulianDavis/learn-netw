import random
import sys

from netlab.checks import capture, eth_frame, icmp, inner_frame, ping, running, udp

TITLE = "Writing a VXLAN endpoint"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

PORT = 4789
A, B, X = "192.0.2.1", "192.0.2.2", "192.0.2.9"         # underlay
OA, OB = "10.11.40.1", "10.11.40.2"                     # overlay

SEND = ("import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        "[s.sendto(bytes.fromhex(h), (sys.argv[1], int(sys.argv[2]))) for h in sys.argv[3:]]")


def build(net):
    net.lan("sw1", {"a": f"{A}/24", "b": f"{B}/24", "x": f"{X}/24"})
    vni = net.data["vni"] = random.randrange(1000, 16_000_000)
    b = net["b"]
    b.must(f"ip link add vx0 type vxlan id {vni} local {B} remote {A} dstport {PORT}")
    b.must(f"ip addr add {OB}/24 dev vx0")
    b.must("ip link set vx0 up")


def show(net):
    vni = net.data["vni"]
    print(f"  underlay: a {A}, b {B}, x {X} on one switch")
    print(f"  b has a kernel VXLAN device: vx0, VNI {vni}, remote {A}, UDP port {PORT}, address {OB}/24")
    print("  a gets the other end, from your program:")
    print(f"    netlab sh a ./bin/minivxlan tap0 {vni} {A} {B}")
    print(f"    netlab sh a ip addr add {OA}/24 dev tap0")
    print("    netlab sh a ip link set tap0 up")


def header(vni, flags=0x08):
    return bytes([flags, 0, 0, 0]) + vni.to_bytes(3, "big") + b"\0"


def arp_probe(mac):
    """A broadcast ARP request from a made-up station: easy to spot on tap0."""
    arp = (b"\x00\x01\x08\x00\x06\x04\x00\x01" + bytes.fromhex(mac.replace(":", "")) + bytes([10, 11, 40, 77])
           + b"\0" * 6 + bytes([10, 11, 40, 1]))
    return eth_frame("ff:ff:ff:ff:ff:ff", mac, 0x0806, arp)


def checks(net, c):
    binary = c.build("minivxlan")
    if not binary:
        return
    a, b, x = net["a"], net["b"], net["x"]
    vni = net.data["vni"]

    with running(a, [binary, "tap0", vni, A, B], startup=0.6) as p:
        c.section("The endpoint")
        info = a.link("tap0") or {}
        c.expect("minivxlan keeps running and a has an Ethernet interface tap0",
                 not p.early_exit and info.get("link_type") == "ether", p.output[-300:] or "no tap0 on a")
        if p.early_exit or not info:
            return
        a.must(f"ip addr add {OA}/24 dev tap0")
        a.must("ip link set tap0 up")
        tap_mac = a.mac("tap0")

        c.section("Talking to the kernel's VXLAN device")
        res = {}
        frames = capture(a, "eth0", during=lambda: res.update(ok=ping(a, OB, count=2)))
        c.expect(f"a can ping {OB} through the tunnel", res["ok"],
                 "watch both sides: tcpdump -lni eth0 udp port 4789 on a, and ip -s link show vx0 on b")
        sent = [u for f in frames if f.pkttype == "outgoing" and (u := udp(f)) and u.dport == PORT]
        c.expect(f"a's frames leave as UDP datagrams {A} > {B}:{PORT}",
                 bool(sent) and all((u.ip.src, u.ip.dst) == (A, B) for u in sent), f"sent: {sent}")
        c.expect(f"each starts with the 8-byte header: flags 0x08, VNI {vni}, reserved bits zero",
                 bool(sent) and all(u.data[:8] == header(vni) for u in sent),
                 f"first 8 bytes sent: {sorted({u.data[:8].hex() for u in sent})}\nexpected: {header(vni).hex()}")
        inner = [f for u in sent if (f := inner_frame(u.data[8:]))]
        c.expect("followed by the frame exactly as the kernel transmitted it on tap0",
                 any(f.src == tap_mac and (m := icmp(f)) and m.type == 8 and m.ip.dst == OB for f in inner),
                 f"inner frames: {inner}")
        b.run(f"ip neigh flush dev vx0")
        c.expect(f"b can ping {OA}: the first frame comes from the other side", lambda: ping(b, OA, count=2))
        c.expect("1400-byte pings pass in both directions",
                 lambda: ping(a, OB, size=1400) and ping(b, OA, size=1400))

        c.section("Only frames that belong on this segment")

        def arrives(node, vni_, flags=0x08, mac="02:aa:00:00:00:01"):
            dgram = header(vni_, flags) + arp_probe(mac)
            got = capture(a, "tap0", during=lambda: node.run([sys.executable, "-c", SEND, A, PORT, dgram.hex()]))
            return any(f.src == mac for f in got)

        c.expect("a frame from b with the right VNI is delivered to tap0 (whatever its source port)",
                 lambda: arrives(b, vni, mac="02:aa:00:00:00:01"),
                 "this one is legitimate: a datagram from the peer's address with a valid header")
        c.expect("the same from b with another VNI is not", lambda: not arrives(b, vni ^ 1, mac="02:aa:00:00:00:02"))
        c.expect("nor one without the I flag", lambda: not arrives(b, vni, flags=0, mac="02:aa:00:00:00:03"))
        c.expect(f"nor one with the right VNI from {X}, which is not the peer",
                 lambda: not arrives(x, vni, mac="02:aa:00:00:00:04"),
                 "anyone who can send a UDP datagram to port 4789 could otherwise put frames on the LAN")
        junk = ["", "08", header(vni).hex(), (header(vni) + b"\xff" * 13).hex()]
        b.run([sys.executable, "-c", SEND, A, PORT] + junk)
        c.expect("after datagrams of 0, 1, 8 and 21 bytes, minivxlan is alive and still forwards",
                 lambda: p.poll() is None and ping(a, OB))

    c.section("Understanding")
    c.ask("Length of the VXLAN header in bytes?", 8, kind="int")
    c.ask("Value of its first byte in a valid packet (hex)?", 0x08, kind="hex")
    c.ask("Your socket is bound to port 4789, so that is the source port of what "
          "you send. Does b's kernel require that source port (yes/no)?", "no")
    c.ask("Does the VXLAN header say which protocol follows it (yes/no)?", "no")
    c.ask(f"b's ARP reply for {OB} is addressed to which MAC: tap0's, or a's eth0's (tap0/eth0)?", "tap0")
    c.ask("Is anything in a VXLAN packet encrypted or authenticated (yes/no)?", "no")
    c.ask("Largest IP packet the overlay can carry over a 1500-byte underlay "
          "without the outer packet exceeding it?", 1450, kind="int")
