import ipaddress
import random

from netlab.checks import ping

TITLE = "Addresses, prefixes and the on-link decision"
REQUIRES = ["ip", "ping", "tcpdump"]

LAN = ipaddress.ip_network("10.4.1.64/26")
GW = "10.4.1.65"
H1 = "10.4.1.126"       # the last usable address of the LAN: the learner works it out
H2 = "10.4.1.70"
SRV = "10.4.1.200"
H3 = "192.168.77.3"     # on the same switch, numbered from a different subnet


def make_drill(rnd):
    """A random interface address plus the facts the checks ask about it."""
    plen = rnd.choice([19, 20, 21, 22, 23, 25, 26, 27, 28, 29])
    while True:
        addr = ipaddress.ip_address(rnd.randrange(int(ipaddress.ip_address("172.16.0.0")),
                                                  int(ipaddress.ip_address("172.31.255.255"))))
        net4 = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
        if addr not in (net4.network_address, net4.broadcast_address):
            break
    # A probe address close to the edge of the subnet, inside or just outside it.
    if rnd.random() < 0.5:
        probe, onlink = net4.broadcast_address - rnd.randrange(1, 4), "yes"
        if probe == addr:
            probe -= 1
    else:
        probe, onlink = net4.broadcast_address + rnd.randrange(1, 4), "no"
    return {"iface": f"{addr}/{plen}", "network": str(net4.network_address),
            "broadcast": str(net4.broadcast_address), "hosts": net4.num_addresses - 2,
            "probe": str(probe), "onlink": onlink}


def build(net):
    r1 = net.router("r1")
    net.lan("sw1", {"h1": None, "h2": f"{H2}/26", "h3": f"{H3}/24", "r1": f"{GW}/26"})
    srv = net.node("srv")
    net.link(r1, srv, a_ip="10.4.1.129/25", b_ip=f"{SRV}/25")
    srv.must("ip route add default via 10.4.1.129")
    net["h2"].must(f"ip route add default via {GW}")
    net.data["drill"] = make_drill(random.Random())


def show(net):
    d = net.data["drill"]
    print(f"  Drill for this run: an interface is configured as {d['iface']}.")
    print(f"  Work out its network address, its broadcast address, how many hosts the")
    print(f"  subnet holds, and whether {d['probe']} is on-link. `netlab check` asks.\n")


def checks(net, c):
    h1, h2, h3, srv = net["h1"], net["h2"], net["h3"], net["srv"]

    c.section("h1's address and routes")
    v4 = [a for a in h1.addrs("eth0") if ":" not in a]
    c.expect(f"h1 eth0 has the last usable address of {LAN}", f"{H1}/26" in v4,
             f"h1 eth0 has: {', '.join(v4) or 'no IPv4 address'}")
    c.expect("that is the only IPv4 address on h1 eth0", len(v4) == 1,
             "one address is enough; reaching h3 is a routing problem, not an addressing one")

    def default_via_gw():
        return any(r.get("dst") == "default" and r.get("gateway") == GW for r in h1.routes())
    c.expect(f"h1 has a default route via {GW}", default_via_gw)

    c.section("Reachability")
    c.expect("h1 can ping h2 (same subnet)", lambda: ping(h1, H2))
    c.expect("h1 can ping srv (through r1)", lambda: ping(h1, SRV))
    c.expect("srv can ping h1", lambda: ping(srv, H1))

    c.section("On-link is a routing decision")

    def direct(node, dst):
        r = node.route_get(dst)
        return bool(r) and r.get("dev") == "eth0" and "gateway" not in r
    c.expect(f"h1 treats {H3} as on-link (no gateway in `ip route get`)", lambda: direct(h1, H3),
             f"ip route add {H3} dev eth0")
    c.expect(f"h3 treats {H1} as on-link", lambda: direct(h3, H1),
             "the echo reply needs a route too")
    c.expect("h1 can ping h3", lambda: ping(h1, H3))
    c.expect("h3 still has only its 192.168.77.3/24 address",
             lambda: [a for a in h3.addrs("eth0") if ":" not in a] == [f"{H3}/24"])

    c.section("Subnet arithmetic")
    c.ask(f"Broadcast address of {LAN}?", str(LAN.broadcast_address), kind="ip")
    c.ask("How many usable host addresses does a /26 have?", 62, kind="int")
    d = net.data["drill"]
    c.ask(f"Network address of {d['iface']}?", d["network"], kind="ip")
    c.ask(f"Broadcast address of {d['iface']}?", d["broadcast"], kind="ip")
    c.ask(f"Usable host addresses in that subnet?", d["hosts"], kind="int")
    c.ask(f"Is {d['probe']} on-link for {d['iface']} (yes/no)?", d["onlink"])

    c.section("What you saw")
    c.ask(f"When h1 pings srv ({SRV}), which IP address does h1 ARP for?", GW, kind="ip")
    c.ask("In which routing table does the kernel keep the routes for a node's own "
          "addresses?", "local")
    c.ask("Route type (first word of the line) the kernel installs there for "
          f"{LAN.broadcast_address}?", "broadcast")
