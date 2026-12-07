import sys
import time

from netlab.checks import capture, ipv4, ping, wait_for

TITLE = "ECMP and failover"
REQUIRES = ["ip", "ping", "tcpdump"]

H1, H2 = "10.5.61.10", "10.5.64.10"
FLOWS = 32
# One UDP datagram from each of FLOWS source ports: FLOWS different flows
# between the same two hosts.
SENDER = (
    "import socket, sys\n"
    f"for port in range(40000, 40000 + {FLOWS}):\n"
    "    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
    "    s.bind(('', port))\n"
    "    s.sendto(b'netlab', (sys.argv[1], 9999))\n"
    "    s.close()\n"
)


def transit_routes(net):
    """r2 and r3 are given: each knows the way to both LANs."""
    net["r2"].must("ip route replace 10.5.61.0/24 via 10.5.60.1")
    net["r2"].must("ip route replace 10.5.64.0/24 via 10.5.60.10")
    net["r3"].must("ip route replace 10.5.61.0/24 via 10.5.60.5")
    net["r3"].must("ip route replace 10.5.64.0/24 via 10.5.60.14")


def build(net):
    h1, h2 = net.node("h1"), net.node("h2")
    r1, r2, r3, r4 = (net.router(f"r{i}") for i in (1, 2, 3, 4))
    net.link(h1, r1, a_ip=f"{H1}/24", b_ip="10.5.61.1/24")              # r1 eth0
    net.link(r1, r2, a_ip="10.5.60.1/30", b_ip="10.5.60.2/30")          # r1 eth1, r2 eth0
    net.link(r1, r3, a_ip="10.5.60.5/30", b_ip="10.5.60.6/30")          # r1 eth2, r3 eth0
    net.link(r2, r4, a_ip="10.5.60.9/30", b_ip="10.5.60.10/30")         # r2 eth1, r4 eth0
    net.link(r3, r4, a_ip="10.5.60.13/30", b_ip="10.5.60.14/30")        # r3 eth1, r4 eth1
    net.link(r4, h2, a_ip="10.5.64.1/24", b_ip=f"{H2}/24")              # r4 eth2
    h1.must("ip route add default via 10.5.61.1")
    h2.must("ip route add default via 10.5.64.1")
    transit_routes(net)


def flows(net, src, dst_ip, taps):
    """Send FLOWS flows from `src` to `dst_ip`; return how many distinct ones
    arrived at each (node, interface) in `taps`."""
    seen = {}

    def run(i=0):
        if i == len(taps):
            src.run([sys.executable, "-c", SENDER, dst_ip], timeout=20)
            return
        name, ifname = taps[i]
        frames = capture(net[name], ifname, during=lambda: run(i + 1))
        seen[name] = len({p.payload[0:2] for p in map(ipv4, frames)
                          if p and p.proto == 17 and p.dst == dst_ip
                          and p.frame.pkttype != "outgoing"})
    run()
    return seen


def nexthops(node, prefix):
    gws = set()
    for r in node.routes(prefix):
        gws.update(nh.get("gateway") for nh in r.get("nexthops", []))
    return gws


def checks(net, c):
    h1, h2, r1, r2, r4 = (net[n] for n in ("h1", "h2", "r1", "r2", "r4"))

    c.section("Multipath routes")
    c.expect("r1 has one route to 10.5.64.0/24 with next hops r2 and r3",
             lambda: nexthops(r1, "10.5.64.0/24") == {"10.5.60.2", "10.5.60.6"},
             "ip route add 10.5.64.0/24 nexthop via ... nexthop via ...")
    c.expect("r4 has one route to 10.5.61.0/24 with next hops r2 and r3",
             lambda: nexthops(r4, "10.5.61.0/24") == {"10.5.60.9", "10.5.60.13"})
    c.expect("h1 can ping h2", lambda: ping(h1, H2))

    c.section("Flows between one pair of hosts use both paths")
    fwd = flows(net, h1, H2, [("r2", "eth0"), ("r3", "eth0"), ("h2", "eth0")])
    c.expect(f"h1 -> h2: all {FLOWS} flows arrive, some through r2 and some through r3",
             fwd.get("h2") == FLOWS and fwd.get("r2", 0) > 0 and fwd.get("r3", 0) > 0,
             f"through r2: {fwd.get('r2')}, through r3: {fwd.get('r3')}, reached h2: {fwd.get('h2')}\n"
             "the default hash looks at addresses only: net.ipv4.fib_multipath_hash_policy")
    rev = flows(net, h2, H1, [("r2", "eth1"), ("r3", "eth1"), ("h1", "eth0")])
    c.expect(f"h2 -> h1: all {FLOWS} flows arrive, some through r2 and some through r3",
             rev.get("h1") == FLOWS and rev.get("r2", 0) > 0 and rev.get("r3", 0) > 0,
             f"through r2: {rev.get('r2')}, through r3: {rev.get('r3')}, reached h1: {rev.get('h1')}")

    c.section("r2 dies")
    # Take both of r2's links down from r2's side: r1 and r4 each see carrier
    # drop on their link to it, as they would if r2 lost power.
    for dev in ("eth0", "eth1"):
        r2.must(f"ip link set dev {dev} down")
    try:
        time.sleep(0.5)
        fwd = flows(net, h1, H2, [("h2", "eth0")])
        rev = flows(net, h2, H1, [("h1", "eth0")])
    finally:
        for dev in ("eth0", "eth1"):
            r2.must(f"ip link set dev {dev} up")
        transit_routes(net)     # r2's static routes went away with its links
    c.expect(f"with r2 gone, all {FLOWS} flows from h1 still reach h2",
             fwd.get("h2") == FLOWS, f"reached h2: {fwd.get('h2')} of {FLOWS}\n"
             "r1 still hashes flows onto the dead next hop: "
             "net.ipv4.conf.all.ignore_routes_with_linkdown")
    c.expect(f"and all {FLOWS} flows from h2 still reach h1",
             rev.get("h1") == FLOWS, f"reached h1: {rev.get('h1')} of {FLOWS}")

    def both_again():
        seen = flows(net, h1, H2, [("r2", "eth0"), ("r3", "eth0"), ("h2", "eth0")])
        return seen.get("h2") == FLOWS and seen.get("r2", 0) > 0 and seen.get("r3", 0) > 0
    c.expect("when r2 comes back, traffic is shared between both paths again",
             lambda: wait_for(both_again, timeout=6, interval=1))

    c.section("Understanding")
    c.ask("With the default hash policy, can two TCP connections between the same "
          "two hosts take different paths (yes/no)?", "no")
    c.ask("Which flag does `ip route` show on a next hop whose link has lost carrier?",
          "linkdown")
    c.ask("r2 stays up but loses its link to r4. Does r1 stop sending flows to r2 (yes/no)?",
          "no")
    c.ask("Which protocol exists to detect a dead forwarding path within "
          "milliseconds (abbreviation)?", "bfd")
    c.ask("Is OSPF a link-state or a distance-vector protocol (link-state/distance-vector)?",
          ["link-state", "link state", "linkstate"])
    c.ask("Which TCP port does BGP use?", 179, kind="int")
