import sys

from netlab.checks import HERE, ping

TITLE = "Break/fix: it pings, but large transfers hang"
REQUIRES = ["ip", "ping", "tcpdump"]

H1, H2, GW, SRV = "10.4.6.2", "10.4.6.3", "10.4.6.1", "10.4.60.2"
SIZE = 300000
XFER = HERE / "xfer.py"
CIRCUITS = {"wan1": ("r1", "eth1", "r2", "eth0"), "wan2": ("r2", "eth1", "r3", "eth0")}


def build(net):
    for r in ("r1", "r2", "r3"):
        net.router(r)
    net.lan("sw1", {"h1": f"{H1}/24", "h2": f"{H2}/24", "r1": f"{GW}/24"})
    # The routers are joined by two layer-2 circuits. wan1 and wan2 are bridges:
    # they forward frames and have no IP addresses of their own.
    net.lan("wan1", {"r1": "10.4.61.1/30", "r2": "10.4.61.2/30"})
    net.lan("wan2", {"r2": "10.4.62.1/30", "r3": "10.4.62.2/30"})
    srv = net.node("srv")
    net.link(net["r3"], srv, a_ip="10.4.60.1/24", b_ip=f"{SRV}/24")
    net.autoroute()

    # One TCP segment per packet, so that what is on the wire is what TCP sent
    # (see lab 1.3 on segmentation offload).
    for h in ("h1", "h2", "srv"):
        net[h].must("ip link set dev eth0 gso_max_segs 1")
    srv.spawn([sys.executable, XFER, "serve", SIZE], name="xfer")

    # Fault 1: one of the circuits carries smaller frames than the routers think.
    wan = net[net.choose("circuit", sorted(CIRCUITS))]
    mtu = net.choose("mtu", [1380, 1400, 1420, 1440])
    for dev in ("p1", "p2", "br0"):
        wan.must(f"ip link set dev {dev} mtu {mtu}")

    # Fault 2: h2 is misaddressed, in one of three ways.
    h2 = net["h2"]
    kind = net.choose("h2", ["gateway", "subnet", "prefix"])
    h2.must("ip addr flush dev eth0")
    if kind == "gateway":       # right address, default route to a router that is not there
        h2.must(f"ip addr add {H2}/24 dev eth0")
        h2.must("ip route add default via 10.4.6.254")
    elif kind == "subnet":      # a digit off: a subnet nobody else is in
        h2.must("ip addr add 10.4.16.3/24 dev eth0")
        h2.must("ip route add default via 10.4.16.1")
    else:                       # prefix too short: remote networks look on-link
        h2.must(f"ip addr add {H2}/16 dev eth0")
        h2.must(f"ip route add default via {GW}")


def _mtu(node, ifname):
    return (node.link(ifname) or {}).get("mtu")


def _xfer(node, mode):
    r = node.run([sys.executable, XFER, mode, SRV, SIZE], timeout=15)
    try:
        return int(r.out.split()[0])
    except (ValueError, IndexError):
        return 0


def _has_mtu(route):
    return any("mtu" in m for m in (route or {}).get("metrics", []))


def checks(net, c):
    h1, h2, srv = net["h1"], net["h2"], net["srv"]

    c.section("Fixed at the cause, not worked around at the hosts")
    c.expect("h1 and srv still have MTU 1500 on eth0",
             _mtu(h1, "eth0") == 1500 and _mtu(srv, "eth0") == 1500,
             "shrinking the end hosts hides the fault from them and leaves it for everyone else")
    for name, (a, a_if, b, b_if) in CIRCUITS.items():
        ends = (_mtu(net[a], a_if), _mtu(net[b], b_if))
        inner = min(_mtu(net[name], d) or 0 for d in ("p1", "p2", "br0"))
        c.expect(f"{name}: the circuit carries what the routers at its ends may send",
                 ends[0] == ends[1] and inner >= ends[0],
                 f"{a} {a_if} mtu {ends[0]}, {b} {b_if} mtu {ends[1]}, circuit carries {inner}")
    # Forget anything learned from ICMP, so the transfers below start cold.
    for n in (h1, srv):
        n.run("ip route flush cache")
    c.expect("no route on h1 or srv pins a smaller MTU",
             lambda: not _has_mtu(h1.route_get(SRV)) and not _has_mtu(srv.route_get(H1)),
             "a per-route mtu on the hosts is another way of hiding the fault")

    c.section("Large transfers complete")
    got = _xfer(h1, "put")
    c.expect(f"h1 uploads {SIZE} bytes to srv", got == SIZE, f"srv received {got}")
    for n in (h1, srv):
        n.run("ip route flush cache")
    got = _xfer(h1, "get")
    c.expect(f"h1 downloads {SIZE} bytes from srv", got == SIZE, f"h1 received {got}")
    c.expect("a 1500-byte ping gets through in each direction",
             lambda: ping(h1, SRV, count=3, size=1472) and ping(srv, H1, count=3, size=1472))

    c.section("h2")
    c.expect(f"h2 eth0 has {H2}/24 and no other IPv4 address",
             lambda: [a for a in h2.addrs("eth0") if ":" not in a] == [f"{H2}/24"],
             f"h2 has: {', '.join(h2.addrs('eth0')) or 'nothing'}")
    c.expect(f"h2 sends traffic for srv to {GW}",
             lambda: (h2.route_get(SRV) or {}).get("gateway") == GW)
    c.expect("h2 can ping srv", lambda: ping(h2, SRV))
    c.expect("srv can ping h2", lambda: ping(srv, H2))
    c.expect("h2 can ping h1", lambda: ping(h2, H1))

    c.section("Diagnosis")
    c.ask("Which circuit was dropping the large packets (wan1/wan2)?", net.data["circuit"])
    c.ask("Did any router send an ICMP error about the packets it lost (yes/no)?", "no")
    c.ask("ICMP type and code a router sends when it cannot forward a DF packet "
          "because of its size, as type/code?", ["3/4", "3 / 4", "3 4"])
    c.ask("Which TCP option, sent in the SYN, tells the peer the largest segment "
          "to send (abbreviation)?", "mss")
