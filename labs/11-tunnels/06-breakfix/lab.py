import sys

from netlab.checks import HERE, capture, icmp, ipv4, ping, tcp

TITLE = "Break/fix: tunnel MTU"
REQUIRES = ["ip", "nft", "tcpdump"]

XFER = HERE / "xfer.py"
SIZE = 300000
RA, RB = "198.51.100.1", "203.0.113.1"
H1, SRV = "10.11.61.2", "10.11.62.2"
GRE = 24                                    # outer IP header + GRE header without options


def build(net):
    ra, h1 = net.site("ra", "h1", "10.11.61.0/24", "198.51.100.0/24", core="c1")
    rb, srv = net.site("rb", "srv", "10.11.62.0/24", "203.0.113.0/24", core="c2")
    c1, c2 = net["c1"], net["c2"]
    net.link(c1, c2, a_ip="192.0.2.1/30", b_ip="192.0.2.2/30")
    c1.must("ip route add 203.0.113.0/24 via 192.0.2.2")
    c2.must("ip route add 198.51.100.0/24 via 192.0.2.1")

    # The tunnel between the two sites, as it was configured long ago.
    for r, local, remote, lan in ((ra, RA, RB, "10.11.62.0/24"), (rb, RB, RA, "10.11.61.0/24")):
        r.must(f"ip link add gre1 type gre local {local} remote {remote}")
        r.must("ip link set gre1 up")
        r.must(f"ip route add {lan} dev gre1")

    # The provider: a link with a smaller MTU in the middle of its network,
    # and routers that never send "fragmentation needed".
    mtu = net.choose("mtu", [1380, 1400, 1420, 1440])
    for c in (c1, c2):
        c.must(f"ip link set dev eth1 mtu {mtu}")
        c.must(["nft", "-f", "-"], input="""
table inet provider {
    chain output {
        type filter hook output priority filter;
        icmp type destination-unreachable icmp code frag-needed drop
    }
}
""")
    # The server: someone hardened it by dropping "unneeded" ICMP.
    srv.must(["nft", "-f", "-"], input="""
table inet hardening {
    chain input {
        type filter hook input priority filter;
        icmp type echo-request accept
        icmp type echo-reply accept
        meta l4proto icmp drop
    }
}
""")
    srv.spawn([sys.executable, XFER, "serve", SIZE], name="xfer")

    # Somebody "made the whole remote site reachable through the tunnel".
    side = net.choose("side", ["ra", "rb"])
    net[side].must(f"ip route add {'203.0.113.0/24' if side == 'ra' else '198.51.100.0/24'} dev gre1")


def show(net):
    print(f"  h1 {H1} -- ra {RA} -- c1 -- c2 -- {RB} rb -- srv {SRV}")
    print("  ra and rb are joined by a GRE tunnel (gre1) that carries 10.11.61.0/24 <-> 10.11.62.0/24")
    print("  c1 and c2 are the provider's routers and srv is another team's server:")
    print("    you may look at them, but the fixes belong on ra and rb")
    print("  what should work, and does not:")
    print(f"    ping from h1 to srv:           netlab sh h1 ping {SRV}")
    print(f"    a download from srv:           netlab sh h1 python3 {XFER} get {SRV}")
    print(f"    an upload to srv:              netlab sh h1 python3 {XFER} put {SRV}")
    print("    path MTU discovery for h1:     a too-large packet with DF set must be answered with")
    print("                                   'fragmentation needed', carrying the tunnel's real MTU")


def xfer(node, mode):
    r = node.run([sys.executable, XFER, mode, SRV, SIZE], timeout=25)
    try:
        return int(r.out.split()[0])
    except (ValueError, IndexError):
        return 0


def checks(net, c):
    ra, rb, c1, c2, h1, srv = (net[n] for n in ("ra", "rb", "c1", "c2", "h1", "srv"))
    path = net.data["mtu"]
    inner = path - GRE                      # the largest packet the tunnel can really carry

    c.section("The tunnel carries packets at all")
    res = {}
    frames = capture(c1, "eth0", during=lambda: res.update(ok=ping(h1, SRV, count=2)))
    c.expect("h1 can ping srv", res["ok"],
             "follow one packet: does it leave ra towards c1? `ip -s tunnel show` counts what each tunnel\n"
             "could not send, and why. `ip route get` the tunnel's remote address on each router")
    c.expect("and the traffic still travels in the GRE tunnel",
             any((ip := ipv4(f)) and ip.proto == 47 and (ip.src, ip.dst) == (RA, RB) for f in frames))

    c.section("Path MTU discovery through the tunnel")
    c.expect(f"a packet of exactly {inner} bytes with DF set gets through (ping -M do -s {inner - 28})",
             lambda: h1.run(f"ping -n -c 2 -W 1 -M do -s {inner - 28} {SRV}").ok,
             f"the narrowest link of the underlay carries {path} bytes, including the tunnel's own headers")
    frames = capture(h1, "eth0", during=lambda: h1.run(f"ping -n -c 2 -W 1 -M do -s 1472 {SRV}"))
    need = [m for f in frames if f.pkttype != "outgoing" and (m := icmp(f)) and (m.type, m.code) == (3, 4)]
    c.expect(f"a 1500-byte packet with DF set is answered with 'fragmentation needed', MTU {inner} or less",
             bool(need) and all(576 <= m.mtu <= inner for m in need),
             f"h1 received: {[(m.ip.src, m.mtu) for m in need] or 'no such ICMP message'}\n"
             "the provider's routers will never send it. The tunnel endpoint can, if it knows the right number")

    c.section("TCP through the tunnel")
    res = {}
    frames = capture(srv, "eth0", during=lambda: res.update(get=xfer(h1, "get")))
    c.expect(f"h1 downloads {SIZE} bytes from srv", res["get"] == SIZE,
             f"got {res['get']} bytes. srv ignores 'fragmentation needed' (its firewall drops it), so it\n"
             "never learns to send smaller segments. The size it uses is the one h1 announced")
    syn = [t for f in frames if f.pkttype != "outgoing" and (t := tcp(f)) and t.has(t.SYN)]
    c.expect(f"h1's SYN arrives at srv announcing an MSS of {inner - 40} or less",
             bool(syn) and all(0 < t.options.get("mss", 0) <= inner - 40 for t in syn),
             f"MSS seen: {[t.options.get('mss') for t in syn]}")
    got = xfer(h1, "put")
    c.expect(f"h1 uploads {SIZE} bytes to srv", got == SIZE, f"srv received {got} bytes")

    c.section("Not yours to change")
    c.expect(f"the provider's link still has MTU {path} and its routers still send no 'fragmentation needed'",
             all((c.link("eth1") or {}).get("mtu") == path and "frag-needed" in c.run("nft list ruleset").out
                 for c in (c1, c2)))
    c.expect("srv's firewall is as it was, and h1 and srv still have MTU 1500",
             "meta l4proto icmp drop" in srv.run("nft list ruleset").out
             and (h1.link("eth0") or {}).get("mtu") == 1500 and (srv.link("eth0") or {}).get("mtu") == 1500)

    c.section("Understanding")
    c.ask("One router had a route that sent the tunnel's own outer packets into "
          "the tunnel. Which counter of `ip -s tunnel show` counted them "
          "(its column name)?", ["deadloop", "dead loop"])
    c.ask(f"The provider's narrow link carries {path} bytes. Largest inner "
          "packet your GRE tunnel can carry without fragmentation?", inner, kind="int")
    c.ask("And the largest TCP MSS that fits (IPv4, no TCP options)?", inner - 40, kind="int")
    c.ask("In which TCP segments is the MSS option carried (one flag name)?", "syn")
    c.ask("MSS clamping on ra rewrote h1's SYN. Whose segment size did that "
          "limit: h1's or srv's (h1/srv)?", "srv")
    c.ask("Does MSS clamping help a UDP application that sends 1400-byte "
          "datagrams with DF set (yes/no)?", "no")
    c.ask("A small ping worked the whole time and large transfers hung. Name of "
          "this failure (three words: PMTU ...)?",
          ["pmtu black hole", "pmtud black hole", "pmtu blackhole", "black hole", "path mtu black hole"])
