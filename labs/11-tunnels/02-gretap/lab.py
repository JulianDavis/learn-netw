from netlab.checks import capture, icmp, inner_frame, ipv4, ping

TITLE = "Layer 2 over layer 3: GRETAP"
REQUIRES = ["ip", "bridge", "tcpdump"]

RA, RB, CORE_A, CORE_B = "198.51.100.1", "203.0.113.1", "198.51.100.254", "203.0.113.254"
H1, H2, H3 = "10.11.20.11", "10.11.20.12", "10.11.20.13"
UNUSED = "10.11.20.99"


def build(net):
    ra, rb, core = net.router("ra"), net.router("rb"), net.router("core")
    h1, h2, h3 = net.node("h1"), net.node("h2"), net.node("h3")
    net.link(ra, h1, a_if="lan1", b_ip=f"{H1}/24")
    net.link(ra, h3, a_if="lan2", b_ip=f"{H3}/24")
    net.link(rb, h2, a_if="lan1", b_ip=f"{H2}/24")
    net.bridge(ra, "br0", ["lan1", "lan2"])
    net.bridge(rb, "br0", ["lan1"])
    net.link(ra, core, a_if="wan", a_ip=f"{RA}/24", b_ip=f"{CORE_A}/24")
    net.link(rb, core, a_if="wan", a_ip=f"{RB}/24", b_ip=f"{CORE_B}/24")
    ra.must(f"ip route add default via {CORE_A}")
    rb.must(f"ip route add default via {CORE_B}")


def show(net):
    print("  site A                                                      site B")
    print(f"  h1 {H1} -- lan1 +-----+                       +-----+")
    print(f"                       | br0 | ra wan -- core -- wan rb | br0 | lan1 -- h2 {H2}")
    print(f"  h3 {H3} -- lan2 +-----+                       +-----+")
    print(f"  ra {RA}, rb {RB}; core has eth0 (to ra) and eth1 (to rb)")
    print("  one subnet, 10.11.20.0/24, in two places. The bridges have no addresses.")
    print("  In this lab the underlay is yours too: you may change ra, rb and core.")


def gre_frames(frames):
    """(outer IPv4, inner Ethernet frame) for every GRETAP packet in `frames`."""
    out = []
    for f in frames:
        ip = ipv4(f)
        if not ip or ip.proto != 47 or ip.frag_off or len(ip.payload) < 4:
            continue
        flags = int.from_bytes(ip.payload[0:2], "big")
        off = 4 + (4 if flags & 0x8000 else 0) + (4 if flags & 0x2000 else 0) + (4 if flags & 0x1000 else 0)
        if int.from_bytes(ip.payload[2:4], "big") == 0x6558 and (inner := inner_frame(ip.payload[off:])):
            out.append((ip, inner))
    return out


def checks(net, c):
    ra, rb, core, h1, h2, h3 = (net[n] for n in ("ra", "rb", "core", "h1", "h2", "h3"))

    c.section("One LAN in two places")
    res = {}
    frames = capture(core, "eth0", during=lambda: res.update(ok=ping(h1, H2, count=2)))
    c.expect("h1 can ping h2", res["ok"],
             "a gretap interface at each router, enslaved to br0, is one more port of the switch")
    c.expect("h3 can ping h2 as well", lambda: ping(h3, H2))
    macs = {n.get("dst"): n.get("lladdr") for n in h2.neigh()}
    c.expect("h2's neighbour entry for h1 holds h1's own Ethernet address: nobody routed",
             macs.get(H1) == h1.mac("eth0"), f"h2 has {macs.get(H1)} for {H1}; h1 is {h1.mac('eth0')}")
    seen = capture(h2, "eth0", during=lambda: ping(h1, UNUSED))
    c.expect("an ARP broadcast from h1 arrives at h2",
             any(f.ethertype == 0x0806 and f.pkttype == "broadcast" and f.src == h1.mac("eth0") for f in seen),
             "h1 asked for an address nobody has; the request must still be flooded to site B")

    c.expect("h1 can ping h2 with TTL 1, as on any single LAN (ping -t 1)",
             lambda: h1.run(f"ping -n -c 1 -W 1 -t 1 {H2}").ok,
             "nothing between h1 and h2 should count as a hop. Look at the TTL of the outer "
             "packet on the core, and at the tunnel's ttl setting (ip -d link show)")

    c.section("On the core")
    carried = [(o, i) for o, i in gre_frames(frames) if o.frame.pkttype != "outgoing"]
    c.expect("the frames travel as GRE (protocol 47) with protocol type 0x6558", bool(carried),
             "core saw no GRE packets carrying Ethernet from site A")
    c.expect(f"between {RA} and {RB}", bool(carried) and all((o.src, o.dst) == (RA, RB) for o, _ in carried))
    c.expect("and what is inside is h1's Ethernet frame, MAC addresses and all",
             any(i.src == h1.mac("eth0") and i.dst == h2.mac("eth0") and (m := icmp(i)) and m.type == 8
                 for _, i in carried),
             f"inner frames: {[i for _, i in carried]}")

    c.section("Full-size frames")
    res = {}
    frames = capture(core, "eth0", during=lambda: res.update(
        ok=h1.run(f"ping -n -c 2 -W 1 -M do -s 1472 {H2}").ok))
    c.expect("h1 can ping h2 with 1500-byte packets (ping -M do -s 1472)", res["ok"],
             "h1 and h2 believe they are on an Ethernet with MTU 1500. The frame plus its\n"
             "encapsulation has to fit through every link of the underlay")
    big = [o for o, _ in gre_frames(frames) if o.frame.pkttype != "outgoing"]
    frags = [ip for f in frames if (ip := ipv4(f)) and ip.fragment]
    c.expect("each crosses the core as one packet of 1538 bytes, not as fragments",
             any(o.total_len == 1538 for o in big) and not frags,
             f"largest GRE packet: {max((o.total_len for o in big), default=0)} bytes; fragments: {len(frags)}")
    c.expect("h2 can ping h1 the same way", lambda: h2.run(f"ping -n -c 1 -W 1 -M do -s 1472 {H1}").ok)

    c.section("Understanding")
    c.ask("How many bytes does GRETAP add in front of the original IP packet "
          "(outer IP header, GRE header, inner Ethernet header)?", 38, kind="int")
    c.ask("GRE protocol type for an Ethernet frame (hex)?", 0x6558, kind="hex")
    c.ask("MTU a gretap interface gets by default over a 1500-byte underlay?", 1462, kind="int")
    c.ask("Are h1 and h2 in the same broadcast domain now (yes/no)?", "yes")
    c.ask("h1 sends a 1500-byte packet with DF set into a tunnel whose MTU is too "
          "small, on a bridge. Does h1 receive an ICMP 'fragmentation needed' (yes/no)?", "no")
    c.ask("A second, parallel tunnel is added between the same two bridges, with "
          "spanning tree off. What have you built (one word)?", ["loop", "a loop"])
    c.ask("In which table on ra do you see that h2's MAC address lives behind "
          "the tunnel port (the command's second word, as in `bridge xxx show`)?", "fdb")
