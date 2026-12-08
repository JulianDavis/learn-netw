from netlab.checks import capture, icmp, ipv4, ping, wait_for, wg, wg_keypair, wg_show

TITLE = "Break/fix: a hub-and-spoke VPN with four faults"
REQUIRES = ["ip", "wg", "nft", "tcpdump"]

PORT = 51820
PUB = {"hub": "198.51.100.1", "s1": "203.0.113.1", "s2": "192.0.2.1"}        # public addresses
TUN = {"hub": "10.12.0.1", "s1": "10.12.0.2", "s2": "10.12.0.3"}             # inside the VPN
LAN = {"hub": "10.12.50.0/24", "s1": "10.12.51.0/24", "s2": "10.12.52.0/24"}
HOST = {"hub": "10.12.50.2", "s1": "10.12.51.2", "s2": "10.12.52.2"}         # h0, h1, h2
HNAME = {"hub": "h0", "s1": "h1", "s2": "h2"}
SPOOF = "10.12.50.77"       # an address in the hub's LAN that a spoke has no business using


def build(net):
    net.site("hub", "h0", LAN["hub"], "198.51.100.0/24")
    net.site("s1", "h1", LAN["s1"], "203.0.113.0/24")
    net.site("s2", "h2", LAN["s2"], "192.0.2.0/24")
    hub, s1, s2, core = (net[n] for n in ("hub", "s1", "s2", "core"))
    # Somewhere between the sites, a firewall that does not pass IP fragments.
    core.must(["nft", "-f", "-"], input="""
        table inet transit {
            chain forward {
                type filter hook forward priority filter;
                ip frag-off & 0x3fff != 0 counter drop comment "no fragments"
            }
        }""")

    stale = net.choose("keys", ["s1", "s2"])            # this spoke's key was replaced; the hub was not told
    looped = "s2" if stale == "s1" else "s1"            # this one routes the hub's address into the tunnel
    fat = net.choose("mtu", ["s1", "s2"])               # this one's wg0 has the wrong MTU
    victim = net.choose("victim", ["s1", "s2"])         # part of this spoke's LAN ...
    thief = "s2" if victim == "s1" else "s1"            # ... is listed for this one on the hub
    how = net.choose("overlap", ["moved", "specific"])

    keys = {n: wg_keypair(net[n]) for n in ("hub", "s1", "s2")}
    old = wg_keypair(net[stale])                        # what the hub still believes
    for n in ("hub", "s1", "s2"):
        net[n].must("ip link add wg0 type wireguard")
        net[n].must(f"ip addr add {TUN[n]}/24 dev wg0")

    allowed = {s: [f"{TUN[s]}/32", LAN[s]] for s in ("s1", "s2")}
    if how == "moved":
        allowed[thief].append(LAN[victim])              # set last, so the victim loses it
    else:
        allowed[thief].append(LAN[victim].replace("/24", "/25"))
    args = ["set", "wg0", "private-key", "/dev/stdin", "listen-port", PORT]
    for s in (victim, thief):
        args += ["peer", old[1] if s == stale else keys[s][1], "allowed-ips", ",".join(allowed[s])]
    wg(hub, *args, input=keys["hub"][0])
    hub.must("ip link set wg0 up")
    for s in ("s1", "s2"):
        hub.must(f"ip route add {LAN[s]} dev wg0")

    for s in ("s1", "s2"):
        nets = "10.12.0.0/16" + (",198.51.100.0/24" if s == looped else "")
        wg(net[s], "set", "wg0", "private-key", "/dev/stdin", "listen-port", PORT, "peer", keys["hub"][1],
           "endpoint", f"{PUB['hub']}:{PORT}", "allowed-ips", nets, "persistent-keepalive", 25, input=keys[s][0])
        net[s].must(f"ip link set wg0 mtu {1500 if s == fat else 1420} up")
        net[s].must("ip route add 10.12.0.0/16 dev wg0")
    net[looped].must("ip route add 198.51.100.0/24 dev wg0")


def show(net):
    print(f"  h1 {HOST['s1']} -- s1 {PUB['s1']} --+")
    print(f"                                 core --- {PUB['hub']} hub -- h0 {HOST['hub']}")
    print(f"  h2 {HOST['s2']} -- s2 {PUB['s2']} ----+")
    print("  a WireGuard hub-and-spoke VPN, interface wg0 everywhere:")
    print(f"    hub {TUN['hub']}, s1 {TUN['s1']}, s2 {TUN['s2']}; each site's LAN is 10.12.5x.0/24")
    print("    s1 and s2 talk only to the hub, and reach each other through it")
    print("  it was working. Then a key was rotated and several people 'tidied up'. There are four faults,")
    print("  on hub, s1 and s2. core belongs to a provider and cannot be changed.")
    print("  to do: every host reaches every other, with packets of any size, and no site can use")
    print("  another site's addresses.")


def checks(net, c):
    hub, s1, s2, core = (net[n] for n in ("hub", "s1", "s2", "core"))
    h = {n: net[HNAME[n]] for n in ("hub", "s1", "s2")}
    sites = ("hub", "s1", "s2")

    c.section("The tunnels")
    spoke_keys = {s: (wg_show(net[s], "wg0") or {}).get("public_key") for s in ("s1", "s2")}
    # A spoke whose session the hub has forgotten notices only when its packets
    # go unanswered, and starts a new handshake some 15 seconds later.
    wait_for(lambda: all(ping(net[s], TUN["hub"]) for s in ("s1", "s2")), timeout=30, interval=1)
    for s in ("s1", "s2"):
        c.expect(f"{s} can ping the hub's VPN address {TUN['hub']}", lambda s=s: ping(net[s], TUN["hub"]),
                 f"compare `wg show wg0` on {s} and on hub: handshake times, transfer counters, keys;\n"
                 f"and ask {s} where it sends the hub's packets: ip route get {PUB['hub']}\n"
                 "(after a change on the hub, a spoke can take 20 seconds to start a new handshake)")
    dev = wg_show(hub, "wg0") or {"peers": {}}
    c.expect("the hub has completed a handshake with both spokes, under the keys they use now",
             all((dev["peers"].get(k) or {}).get("handshake") for k in spoke_keys.values()),
             f"hub's peers: {[(k[:8], p['handshake'] and 'handshake' or 'never') for k, p in dev['peers'].items()]}")

    c.section("Every host reaches every other")
    for a in sites:
        for b in sites:
            if a < b:
                c.expect(f"{HNAME[a]} <-> {HNAME[b]}",
                         lambda a=a, b=b: ping(h[a], HOST[b]) and ping(h[b], HOST[a]),
                         "on the hub, which peer does each address belong to? wg show wg0 allowed-ips")

    c.section("Packets of any size")
    res = {}

    def big():      # 2000 bytes of payload: the sender fragments, so 1500-byte packets reach the routers
        for s in ("s1", "s2"):
            res[s] = ping(h[s], HOST["hub"], size=2000) and ping(h["hub"], HOST[s], size=2000)
        res["x"] = ping(h["s1"], HOST["s2"], size=2000) and ping(h["s2"], HOST["s1"], size=2000)

    frames = capture(core, "eth0", during=big)
    for s in ("s1", "s2"):
        c.expect(f"2000-byte pings pass between {HNAME[s]} and h0, in both directions", res[s],
                 "small packets pass and large ones vanish: what does the core do, and to which packets?\n"
                 "nft list ruleset on core is allowed; changing it is not")
    c.expect("and between h1 and h2", res["x"])
    frags = [ip for f in frames if (ip := ipv4(f)) and ip.fragment]
    c.expect("without the routers sending fragments into the core", all(res.values()) and not frags, f"{frags[:3]}")

    c.section("Sites keep to their own addresses")
    for s in ("s1", "s2"):
        net[s].run(f"ip addr add {SPOOF}/32 dev lo")
        try:
            other = "s2" if s == "s1" else "s1"
            got = capture(h[other], "eth0", during=lambda: (ping(net[s], HOST[other], iface=TUN[s]),
                                                           ping(net[s], HOST[other], iface=SPOOF)))
        finally:
            net[s].run(f"ip addr del {SPOOF}/32 dev lo")
        srcs = {m.ip.src for f in got if f.pkttype != "outgoing" and (m := icmp(f)) and m.type == 8}
        c.expect(f"{s} cannot send into the VPN from {SPOOF}, an address of the hub's LAN",
                 TUN[s] in srcs and SPOOF not in srcs,
                 f"{HNAME[other]} received echo requests from: {sorted(srcs) or 'nobody'}\n"
                 "on the hub each spoke gets exactly its own networks, not a prefix that covers everyone's")

    c.section("Not by changing the core")
    rules = core.run("nft list ruleset").out
    c.expect("the core's firewall is as it was", "frag-off" in rules and "drop" in rules)
    c.expect("the core still has no routes to 10.12.x.x",
             not [r for r in core.routes() if str(r.get("dst", "")).startswith("10.12.")])

    c.section("Understanding")
    c.ask("A spoke's `wg show` says 'transfer: 0 B received' and the sent "
          "counter grows by 148 bytes every few seconds. Is a handshake completing (yes/no)?", "no")
    c.ask("The hub receives a handshake initiation from a public key it has no "
          "peer for. Does it send anything back (yes/no)?", "no")
    c.ask("Peer A is given 10.12.51.0/24, and then peer B is given the same "
          "prefix. Which of them has it afterwards (a/b)?", "b")
    c.ask("Peer A has 10.12.51.0/24 and peer B has 10.12.51.0/25. Which one "
          "gets a packet for 10.12.51.2 (a/b)?", "b")
    c.ask("And a packet that arrives from A with source address 10.12.51.2: "
          "is it accepted (yes/no)?", "no")
    c.ask("How many bytes does WireGuard add to a packet, outer IPv4 and UDP "
          "headers included?", 60, kind="int")
    c.ask("wg0's default MTU is 1420, not 1440. For which outer protocol does "
          "that leave room (ipv4/ipv6)?", "ipv6")
    c.ask("Does WireGuard set the DF bit on the packets it sends to the "
          "endpoint (yes/no)?", "no")
