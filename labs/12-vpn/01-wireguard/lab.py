from netlab.checks import capture, icmp, ipv4, ping, udp, wait_for, wg_show

TITLE = "WireGuard: keys, peers and cryptokey routing"
REQUIRES = ["ip", "wg", "tcpdump"]

PORT = 51820
RA, RB = "198.51.100.1", "203.0.113.1"
ROAD_1, ROAD_2 = "192.0.2.10", "198.18.0.10"       # road's two ways out
H1, H2 = "10.12.1.2", "10.12.2.2"
TA, TB, TR = "10.12.0.1", "10.12.0.2", "10.12.0.3"  # addresses inside the VPN
SPOOF = "10.12.99.9"


def build(net):
    net.site("ra", "h1", "10.12.1.0/24", "198.51.100.0/24")
    net.site("rb", "h2", "10.12.2.0/24", "203.0.113.0/24")
    road, core = net.node("road"), net["core"]
    net.link(road, core, a_ip=f"{ROAD_1}/24", b_ip="192.0.2.254/24")
    net.link(road, core, a_ip=f"{ROAD_2}/24", b_ip="198.18.0.254/24")
    road.must("ip route add default via 192.0.2.254 metric 100")
    road.must("ip route add default via 198.18.0.254 metric 200")


def show(net):
    print(f"  h1 {H1} -- ra {RA} --+")
    print(f"                              core --+-- {ROAD_1} (eth0)  road")
    print(f"  h2 {H2} -- rb {RB} --+        +-- {ROAD_2} (eth1)")
    print("  core knows nothing about 10.12.x.x. road is a laptop with two ways out; it prefers eth0.")
    print("  to build, with interfaces called wg0:")
    print(f"    ra {TA}/24, UDP port {PORT};  rb {TB}/24, UDP port {PORT};  road {TR}/24")
    print("    site to site:  10.12.1.0/24 <-> 10.12.2.0/24 between ra and rb")
    print("    road warrior:  road reaches 10.12.1.0/24 through ra, and nothing else through the VPN")


def wg_packets(frames):
    """(UDP datagram, WireGuard message type) for what looks like WireGuard."""
    return [(u, u.data[0]) for f in frames if (u := udp(f)) and len(u.data) >= 32
            and u.data[0] in (1, 2, 3, 4) and u.data[1:4] == b"\0\0\0"]


def checks(net, c):
    ra, rb, road, core, h1, h2 = (net[n] for n in ("ra", "rb", "road", "core", "h1", "h2"))
    dev = {n.name: wg_show(n, "wg0") for n in (ra, rb, road)}

    c.section("Three WireGuard devices")
    c.expect("ra, rb and road each have a WireGuard interface wg0 with a key",
             all(d and d["public_key"] != "(none)" for d in dev.values()),
             f"missing or without a private key: {[n for n, d in dev.items() if not d or d['public_key'] == '(none)']}")
    if not all(dev.values()):
        return
    c.expect(f"ra and rb listen on UDP port {PORT}",
             dev["ra"]["listen_port"] == PORT and dev["rb"]["listen_port"] == PORT,
             f"ra: {dev['ra']['listen_port']}, rb: {dev['rb']['listen_port']}")
    keys = {d["public_key"] for d in dev.values()}
    c.expect("each has its own key pair", len(keys) == 3, "a private key identifies one device; never copy it")

    c.section("Site to site")
    c.expect(f"ra can ping rb's address inside the VPN, {TB}", lambda: ping(ra, TB))
    res = {}
    frames = capture(core, "eth0", during=lambda: res.update(ok=ping(h1, H2, count=2)))
    c.expect("h1 can ping h2", res["ok"],
             "three things per direction: a route into wg0, the peer's AllowedIPs covering the destination,\n"
             "and on the far side AllowedIPs covering the source")
    c.expect("h2 can ping h1", lambda: ping(h2, H1))
    wgp = wg_packets(frames)
    c.expect(f"on the core this is UDP between {RA} and {RB}, port {PORT}: WireGuard transport messages (type 4)",
             any(t == 4 and {u.ip.src, u.ip.dst} == {RA, RB} and PORT in (u.sport, u.dport) for u, t in wgp),
             f"core saw: {sorted({(u.ip.src, u.ip.dst, t) for u, t in wgp})}")
    clear = [ip for f in frames if (ip := ipv4(f)) and (ip.src.startswith("10.12.") or ip.dst.startswith("10.12."))]
    c.expect("and nothing with a 10.12 address is visible there", not clear, f"{clear[:3]}")

    c.section("Cryptokey routing")
    rb.run(f"ip addr add {SPOOF}/32 dev lo")
    try:
        got = capture(h1, "eth0", during=lambda: (ping(rb, H1, iface=TB), ping(rb, H1, iface=SPOOF)))
    finally:
        rb.run(f"ip addr del {SPOOF}/32 dev lo")
    srcs = {m.ip.src for f in got if f.pkttype != "outgoing" and (m := icmp(f)) and m.type == 8}
    c.expect(f"a packet rb sends through the tunnel from {TB} reaches h1", TB in srcs)
    c.expect(f"one it sends from {SPOOF}, an address ra was never told rb may use, does not",
             TB in srcs and SPOOF not in srcs,
             "AllowedIPs is also a filter on what a peer may send: list networks, not 0.0.0.0/0")

    c.section("The road warrior")
    c.expect("road can ping h1", lambda: ping(road, H1),
             "road names ra's public address as its endpoint; ra needs no endpoint for road, it learns it")
    c.expect("road's traffic for h2 does not go into the VPN",
             (road.route_get(H2) or {}).get("dev") != "wg0",
             "a route for exactly the networks that should use the tunnel, not a default route")
    road_key = dev["road"]["public_key"]
    before = (wg_show(ra, "wg0")["peers"].get(road_key) or {}).get("endpoint")
    c.expect(f"ra has learned road's address: endpoint {ROAD_1}", (before or "").startswith(ROAD_1 + ":"),
             f"ra's endpoint for road's key: {before}")
    road.must("ip link set eth0 down")          # the laptop leaves its first network
    try:
        c.expect("road loses its first network, and can still ping h1 over the second",
                 lambda: wait_for(lambda: ping(road, H1), timeout=6, interval=0.5),
                 "nothing has to be reconfigured for this to work: what does ra need to see?")
        after = (wg_show(ra, "wg0")["peers"].get(road_key) or {}).get("endpoint")
        c.expect(f"ra now sends to {ROAD_2}: it followed the peer", (after or "").startswith(ROAD_2 + ":"),
                 f"ra's endpoint for road's key: {after}")
    finally:
        road.run("ip link set eth0 up")
        road.run("ip route add default via 192.0.2.254 metric 100")

    c.section("Understanding")
    c.ask("Which transport protocol carries WireGuard (tcp/udp)?", "udp")
    c.ask("Length in bytes of the UDP payload of a handshake initiation (capture one)?", 148, kind="int")
    c.ask("First byte of a WireGuard message that carries a data packet?", 4, kind="int")
    c.ask("How long is a WireGuard key in bytes?", 32, kind="int")
    c.ask("Two peers are idle and neither has a persistent keepalive. Does "
          "WireGuard send anything (yes/no)?", "no")
    c.ask("ra receives a correctly authenticated packet from a known peer, but "
          "from a new source address. Does it update that peer's endpoint (yes/no)?", "yes")
    c.ask("road is behind a NAT and must stay reachable from ra when idle. "
          "Which peer setting keeps the NAT mapping alive?",
          ["persistent-keepalive", "persistentkeepalive", "persistent keepalive", "keepalive"])
    c.ask("A packet is to be sent out of wg0. What decides which peer gets it: "
          "the routing table or AllowedIPs (routing/allowedips)?", ["allowedips", "allowed-ips", "allowed ips"])
