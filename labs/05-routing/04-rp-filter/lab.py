from netlab.checks import capture, icmp, ping

TITLE = "Reverse-path filtering and source address selection"
REQUIRES = ["ip", "ping", "tcpdump", "nstat"]

C1 = "10.5.40.10"
SRV_A, SRV_B = "10.5.41.2", "10.5.42.2"     # srv eth0 and eth1
SERVICE = "10.5.49.1"                       # srv's service address, on lo


def build(net):
    r1, c1, srv = net.router("r1"), net.node("c1"), net.node("srv")
    net.link(c1, r1, a_ip=f"{C1}/24", b_ip="10.5.40.1/24")          # r1 eth0
    net.link(r1, srv, a_ip="10.5.41.1/24", b_ip=f"{SRV_A}/24")      # r1 eth1, srv eth0
    net.link(r1, srv, a_ip="10.5.42.1/24", b_ip=f"{SRV_B}/24")      # r1 eth2, srv eth1
    c1.must("ip route add default via 10.5.40.1")
    # srv is multihomed, with one default route: everything leaves by eth0.
    srv.must("ip route add default via 10.5.41.1")
    srv.must(f"ip addr add {SERVICE}/32 dev lo")
    r1.must(f"ip route add {SERVICE} via {SRV_A}")
    # ...and it checks the source address of what it receives, strictly.
    for k in ("all", "default", "eth0", "eth1"):
        srv.sysctl(f"net.ipv4.conf.{k}.rp_filter", 1)


def rp_mode(node, ifname):
    """The rp_filter mode in force on an interface: the larger of `all` and its own."""
    vals = [node.sysctl(f"net.ipv4.conf.{k}.rp_filter") for k in ("all", ifname)]
    return max(int(v) for v in vals if v is not None)


def checks(net, c):
    c1, srv = net["c1"], net["srv"]

    c.section("srv still filters strictly")
    for ifname in ("eth0", "eth1"):
        c.expect(f"strict reverse-path filtering is in force on srv {ifname}",
                 lambda i=ifname: rp_mode(srv, i) == 1,
                 "fix the routing, not the filter: the mode in force is max(all, interface)")

    c.section("Both of srv's addresses answer")
    c.expect(f"c1 can ping {SRV_A}", lambda: ping(c1, SRV_A))
    c.expect(f"c1 can ping {SRV_B}", lambda: ping(c1, SRV_B),
             "srv receives the request on eth1 but would answer through eth0")
    frames = capture(srv, "eth1", during=lambda: ping(c1, SRV_B))
    out = [m for m in map(icmp, frames)
           if m and m.type == 0 and m.ip.frame.pkttype == "outgoing" and m.ip.src == SRV_B]
    c.expect(f"the reply from {SRV_B} leaves by eth1, the interface the request came in on",
             bool(out), "a rule selecting on the source address, and a table whose "
             "default route goes out of eth1")

    c.section("Source address selection")
    res = {}
    frames = capture(c1, "eth0", during=lambda: res.update(ok=ping(srv, C1)))
    srcs = {m.ip.src for m in map(icmp, frames)
            if m and m.type == 8 and m.ip.frame.pkttype != "outgoing"}
    c.expect(f"when srv pings c1, the request arrives from the service address {SERVICE}",
             srcs == {SERVICE}, f"c1 saw requests from: {sorted(srcs) or 'nobody'}\n"
             "a route can name the source address to prefer: `src`")
    c.expect("and c1's reply finds its way back", res.get("ok"))

    c.section("Understanding")
    c.ask("rp_filter value for loose mode?", 2, kind="int")
    c.ask("conf.all.rp_filter is 2 and conf.eth1.rp_filter is 1. Which mode is in "
          "force on eth1 (strict/loose)?", "loose")
    c.ask("Which counter in `nstat -az` counts packets dropped by the reverse-path "
          "filter?", ["tcpextipreversepathfilter", "ipreversepathfilter"])
    c.ask("Before your fix: source address of srv's ping to c1?", SRV_A, kind="ip")
    c.ask("A packet arriving from the network with a source address that cannot be "
          "right (127.0.0.1, say) is called a ___ (one word)?", ["martian", "martians"])
    c.ask("Which sysctl makes the kernel log such packets?", ["log_martians",
          "net.ipv4.conf.all.log_martians"])
