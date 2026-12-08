import random

from netlab.checks import capture, icmp, inner_frame, ping, udp

TITLE = "Geneve and L2TPv3: the same idea with other headers"
REQUIRES = ["ip", "tcpdump"]

PORT = 6081
RA, RB = "198.51.100.1", "203.0.113.1"
H1, H2 = "10.11.51.2", "10.11.52.2"
TA, TB = "10.11.50.1", "10.11.50.2"         # the tunnel's own addresses


def build(net):
    net.site("ra", "h1", "10.11.51.0/24", "198.51.100.0/24")
    net.site("rb", "h2", "10.11.52.0/24", "203.0.113.0/24")
    net.data["vni"] = random.randrange(1000, 16_000_000)


def show(net):
    print(f"  h1 {H1} -- ra {RA} -- core -- {RB} rb -- h2 {H2}")
    print("  core knows nothing about 10.11.x.x")
    print(f"  to build: a Geneve tunnel between ra and rb with VNI {net.data['vni']} (UDP port {PORT}),")
    print(f"    addressed {TA}/30 on ra and {TB}/30 on rb, that carries 10.11.51.0/24 <-> 10.11.52.0/24")


class Geneve:
    """The Geneve header and what follows it in a UDP datagram (RFC 8926)."""

    def __init__(self, u):
        d = u.data
        self.udp = u
        self.version = d[0] >> 6
        self.opt_len = (d[0] & 0x3F) * 4
        self.oam, self.critical = bool(d[1] & 0x80), bool(d[1] & 0x40)
        self.proto = int.from_bytes(d[2:4], "big")
        self.vni = int.from_bytes(d[4:7], "big")
        self.inner = inner_frame(d[8 + self.opt_len:])


def checks(net, c):
    ra, rb, core, h1, h2 = (net[n] for n in ("ra", "rb", "core", "h1", "h2"))
    vni = net.data["vni"]

    c.section("The tunnel")
    c.expect(f"ra can ping the far end of the tunnel, {TB}", lambda: ping(ra, TB),
             "a geneve interface is an Ethernet-like device: it gets an address and does ARP through the tunnel")
    res = {}
    frames = capture(core, "eth0", during=lambda: res.update(ok=ping(h1, H2, count=2)))
    c.expect("h1 can ping h2", res["ok"], "each router needs a route to the other site's LAN via the tunnel")
    c.expect("and h2 can ping h1", lambda: ping(h2, H1))

    c.section("On the core")
    gnv = [Geneve(u) for f in frames if f.pkttype != "outgoing" and (u := udp(f)) and u.dport == PORT
           and len(u.data) >= 22]
    c.expect(f"the packets are UDP datagrams {RA} > {RB}:{PORT}",
             bool(gnv) and all((g.udp.ip.src, g.udp.ip.dst) == (RA, RB) for g in gnv),
             f"core saw {len(gnv)} datagrams to port {PORT} from site A")
    c.expect(f"Geneve version 0, VNI {vni}", bool(gnv) and all(g.version == 0 and g.vni == vni for g in gnv),
             f"VNIs seen: {sorted({g.vni for g in gnv})}")
    c.expect("protocol type 0x6558: an Ethernet frame follows", bool(gnv) and all(g.proto == 0x6558 for g in gnv),
             f"protocol types: {sorted({hex(g.proto) for g in gnv})}")
    c.expect(f"inside it, the echo request {H1} > {H2}",
             any((m := icmp(g.inner)) and (m.ip.src, m.ip.dst, m.type) == (H1, H2, 8) for g in gnv if g.inner))
    c.expect("a 1400-byte ping passes", lambda: ping(h1, H2, size=1400))
    c.expect("the core still has no route to any 10.11 network",
             not any(str(r.get("dst", "")).startswith("10.11.") for r in core.routes()))

    c.section("Understanding")
    c.ask("UDP destination port of Geneve?", PORT, kind="int")
    c.ask("Length of the Geneve header without options, in bytes?", 8, kind="int")
    c.ask("Geneve has a field VXLAN lacks, which says what the payload is. "
          "Its value for an Ethernet frame (hex)?", 0x6558, kind="hex")
    c.ask("Can a Geneve header carry additional, variable-length metadata (yes/no)?", "yes")
    c.ask("MTU of your geneve interface on ra?", 1450, kind="int")
    c.ask("IP protocol number of L2TPv3 when it runs directly over IP?", 115, kind="int")
    c.ask("UDP port of L2TP when it runs over UDP?", 1701, kind="int")
    c.ask("How many bits wide is an L2TPv3 session ID?", 32, kind="int")
    c.ask("Which of the three was designed to carry PPP sessions from an access "
          "network to an ISP, and is still what DSL wholesale uses "
          "(vxlan/geneve/l2tp)?", "l2tp")
