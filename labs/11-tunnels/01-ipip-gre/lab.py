import random

from netlab.checks import capture, icmp, inner_packet, ipv4, ping

TITLE = "IPIP and GRE: a tunnel across a routed underlay"
REQUIRES = ["ip", "tcpdump"]

RA, RB = "198.51.100.1", "203.0.113.1"          # the routers' public addresses
H1, H2, H3, H4 = "10.11.1.2", "10.11.2.2", "10.11.3.2", "10.11.4.2"


def build(net):
    ra, _ = net.site("ra", "h1", "10.11.1.0/24", "198.51.100.0/24")
    rb, _ = net.site("rb", "h2", "10.11.2.0/24", "203.0.113.0/24")
    # A second network at each site.
    for r, name, lan in ((ra, "h3", "10.11.3"), (rb, "h4", "10.11.4")):
        h = net.node(name)
        net.link(r, h, a_ip=f"{lan}.1/24", b_ip=f"{lan}.2/24")
        h.must(f"ip route add default via {lan}.1")
    net.data["key"] = random.randrange(1000, 60000)


def show(net):
    print("  site A                                         site B")
    print(f"  h1 {H1} --+                                +-- h2 {H2}")
    print(f"               ra {RA} -- core -- {RB} rb")
    print(f"  h3 {H3} --+                                +-- h4 {H4}")
    print("  core routes between the two public networks and knows nothing about 10.11.x.x")
    print("  to build:")
    print("    an IPIP tunnel between ra and rb that carries 10.11.1.0/24 <-> 10.11.2.0/24")
    print("    a GRE tunnel between ra and rb that carries 10.11.3.0/24 <-> 10.11.4.0/24,")
    print(f"      with key {net.data['key']} and checksums")


class Gre:
    """The GRE header at the start of `data` (RFC 2784, RFC 2890)."""

    def __init__(self, data):
        flags = int.from_bytes(data[0:2], "big")
        self.csum, self.has_key, self.has_seq = bool(flags & 0x8000), bool(flags & 0x2000), bool(flags & 0x1000)
        self.version = flags & 7
        self.proto = int.from_bytes(data[2:4], "big")
        off = 4
        if self.csum:
            off += 4
        self.key = None
        if self.has_key:
            self.key = int.from_bytes(data[off:off + 4], "big")
            off += 4
        if self.has_seq:
            off += 4
        self.hlen, self.payload = off, data[off:]


def tunnelled(core, sender, dst, size=None):
    """Ping from `sender` to `dst`; return (answered, the IPv4 packets core saw
    arriving from site A)."""
    res = {}
    frames = capture(core, "eth0", during=lambda: res.update(ok=ping(sender, dst, size=size)))
    return res["ok"], [ip for f in frames if f.pkttype != "outgoing" and (ip := ipv4(f))]


def checks(net, c):
    h1, h2, h3, h4, core = (net[n] for n in ("h1", "h2", "h3", "h4", "core"))
    key = net.data["key"]

    c.section("IPIP: 10.11.1.0/24 <-> 10.11.2.0/24")
    ok, pkts = tunnelled(core, h1, H2)
    c.expect("h1 can ping h2", ok, "ra needs a route for 10.11.2.0/24 into its tunnel, and rb one for the way back")
    outer = [p for p in pkts if p.proto == 4]
    c.expect("on the core the request is an IP packet inside an IP packet (protocol 4)", bool(outer),
             f"core saw from site A: {pkts or 'nothing'}")
    c.expect(f"outer addresses {RA} > {RB}", bool(outer) and all((p.src, p.dst) == (RA, RB) for p in outer),
             f"{outer}")
    inner = [m for p in outer if (m := icmp(inner_packet(p.payload)))]
    c.expect(f"inner packet: the echo request {H1} > {H2}, untouched",
             any((m.ip.src, m.ip.dst, m.type) == (H1, H2, 8) for m in inner), f"inner: {inner}")
    c.expect("and back: h2 can ping h1", lambda: ping(h2, H1))

    c.section("GRE: 10.11.3.0/24 <-> 10.11.4.0/24")
    ok, pkts = tunnelled(core, h3, H4)
    c.expect("h3 can ping h4", ok)
    gre = [(p, Gre(p.payload)) for p in pkts if p.proto == 47 and len(p.payload) >= 4]
    c.expect("on the core the request is GRE (protocol 47) carrying IPv4 (0x0800)",
             bool(gre) and all(g.proto == 0x0800 and g.version == 0 for _, g in gre),
             f"core saw from site A: {pkts or 'nothing'}")
    c.expect(f"the GRE header carries key {key}", bool(gre) and all(g.key == key for _, g in gre),
             f"keys seen: {sorted({g.key for _, g in gre}, key=str)}")
    # The checksum's value is not checked: over veth the kernel leaves it to
    # "the hardware" (lab 1.3), so in a capture it is not yet filled in.
    c.expect("and a checksum field (the C bit is set)", bool(gre) and all(g.csum for _, g in gre))
    inner = [m for _, g in gre if (m := icmp(inner_packet(g.payload)))]
    c.expect(f"inner packet: the echo request {H3} > {H4}",
             any((m.ip.src, m.ip.dst, m.type) == (H3, H4, 8) for m in inner), f"inner: {inner}")
    c.expect("and back: h4 can ping h3", lambda: ping(h4, H3))

    c.section("Each pair of networks in its own tunnel")
    _, pkts = tunnelled(core, h1, H2)
    c.expect("traffic for 10.11.2.0/24 is not sent through the GRE tunnel",
             not any(p.proto == 47 for p in pkts), f"{[p for p in pkts if p.proto == 47]}")
    c.expect("the core still has no route to any 10.11 network",
             not any(str(r.get("dst", "")).startswith("10.11.") for r in core.routes()))
    c.expect("a 1400-byte ping passes through each tunnel",
             lambda: ping(h1, H2, size=1400) and ping(h3, H4, size=1400))

    c.section("Understanding")
    c.ask("IP protocol number of IPIP (an IPv4 packet directly inside an IPv4 packet)?", 4, kind="int")
    c.ask("IP protocol number of GRE?", 47, kind="int")
    c.ask("How many bytes does IPIP add to each packet?", 20, kind="int")
    c.ask("How many bytes does your GRE tunnel add (outer IP header, GRE header "
          "with checksum and key)?", 32, kind="int")
    c.ask("MTU of your IPIP tunnel interface on ra?", 1480, kind="int")
    c.ask("MTU of your GRE tunnel interface on ra?", 1468, kind="int")
    c.ask("A packet arrives at rb with the right addresses and GRE key "
          f"{key + 1}. Is it delivered into your tunnel (yes/no)?", "no")
    c.ask("Does core need a route to 10.11.2.0/24 for h1 to reach h2 (yes/no)?", "no")
