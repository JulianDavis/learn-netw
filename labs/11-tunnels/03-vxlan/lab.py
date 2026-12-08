import random

from netlab.checks import capture, icmp, inner_frame, ping, udp

TITLE = "VXLAN: many LANs over one IP network"
REQUIRES = ["ip", "bridge", "tcpdump"]

PORT = 4789
VTEP = {"v1": "198.51.100.1", "v2": "203.0.113.1", "v3": "192.0.2.1"}
HOST = {"h1": "10.11.30.11", "h2": "10.11.30.12", "h3": "10.11.30.13"}
UNUSED = "10.11.30.99"


def build(net):
    core = net.router("core")
    for (v, ip), (h, hip) in zip(VTEP.items(), HOST.items()):
        r, host = net.router(v), net.node(h)
        net.link(r, host, a_if="lan1", b_ip=f"{hip}/24")
        net.bridge(r, "br0", ["lan1"])
        gw = ip.rsplit(".", 1)[0] + ".254"
        net.link(r, core, a_if="wan", a_ip=f"{ip}/24", b_ip=f"{gw}/24")
        r.must(f"ip route add default via {gw}")
    net.data["vni"] = random.randrange(1000, 16_000_000)


def show(net):
    print("  three sites, one subnet (10.11.30.0/24), an IP network in between:")
    for (v, ip), (h, hip), dev in zip(VTEP.items(), HOST.items(), ("eth0", "eth1", "eth2")):
        print(f"    {h} {hip} -- lan1 [br0] {v} wan {ip} -- {dev} core")
    print(f"  to build: a VXLAN segment with VNI {net.data['vni']} on UDP port {PORT} that joins the three bridges")
    print("  the core does not forward multicast: each VTEP has to be told where the others are")


class Vxlan:
    """The VXLAN header and inner frame in a UDP datagram (RFC 7348)."""

    def __init__(self, u):
        d = u.data
        self.udp = u
        self.flags = d[0]
        self.vni = int.from_bytes(d[4:7], "big")
        self.reserved_zero = d[1:4] == b"\0\0\0" and d[7] == 0
        self.inner = inner_frame(d[8:])


def vxlan_in(frames, direction="in"):
    """VXLAN packets among `frames`: those arriving ("in") or leaving ("out")."""
    out = []
    for f in frames:
        if (f.pkttype == "outgoing") != (direction == "out"):
            continue
        u = udp(f)
        if u and u.dport == PORT and len(u.data) >= 22:
            out.append(Vxlan(u))
    return out


def checks(net, c):
    core = net["core"]
    h1, h2, h3 = (net[h] for h in HOST)
    vni = net.data["vni"]
    mac = {h: net[h].mac("eth0") for h in HOST}

    c.section("One segment, three sites")
    res = {}
    frames = capture(core, "eth0", during=lambda: res.update(ok=ping(h1, HOST["h2"], count=2)))
    c.expect("h1 can ping h2", res["ok"],
             "each VTEP needs a vxlan interface in its bridge, and a way to reach VTEPs it has not heard from")
    c.expect("h1 can ping h3, and h2 can ping h3", lambda: ping(h1, HOST["h3"]) and ping(h2, HOST["h3"]))
    seen = {h: capture(net[h], "eth0", during=lambda: ping(h1, UNUSED)) for h in ("h2", "h3")} if res["ok"] else {}
    c.expect("an ARP broadcast from h1 is flooded to both other sites",
             bool(seen) and all(any(f.ethertype == 0x0806 and f.src == mac["h1"] for f in fr) for fr in seen.values()),
             "broadcast, unknown unicast and multicast go to every VTEP on the flood list")

    c.section("On the core")
    vx = vxlan_in(frames)
    c.expect(f"h1's frames travel in UDP datagrams to port {PORT}", bool(vx), "core saw none arriving from v1")
    c.expect(f"from {VTEP['v1']} to {VTEP['v2']}: the underlay only ever sees VTEP addresses",
             any((v.udp.ip.src, v.udp.ip.dst) == (VTEP["v1"], VTEP["v2"]) for v in vx))
    c.expect(f"the VXLAN header has the I flag set and VNI {vni}",
             bool(vx) and all(v.flags == 0x08 and v.vni == vni for v in vx),
             f"flags/VNIs seen: {sorted({(hex(v.flags), v.vni) for v in vx})}")
    c.expect("inside is h1's Ethernet frame with the echo request",
             any(v.inner.src == mac["h1"] and v.inner.dst == mac["h2"] and (m := icmp(v.inner)) and m.type == 8
                 for v in vx))

    c.section("Learning")
    # h1 and h2 have talked. A VTEP that has learned where h2's MAC lives
    # sends h1's unicast frames to that VTEP only.
    ping(h1, HOST["h2"])
    frames = capture(core, "eth2", during=lambda: ping(h1, HOST["h2"], count=2))
    stray = [v for v in vxlan_in(frames, "out") if v.inner.dst == mac["h2"]]
    c.expect("once learned, frames from h1 to h2 are no longer sent to v3", res["ok"] and not stray,
             f"core forwarded {len(stray)} such packets to v3; a vxlan device learns unless told `nolearning`")

    c.section("Understanding")
    c.ask("How many bits wide is the VNI?", 24, kind="int")
    c.ask("How many bytes does VXLAN add in front of the inner IP packet over IPv4 "
          "(outer IP, UDP, VXLAN and inner Ethernet headers)?", 50, kind="int")
    c.ask("The FDB entry with MAC address 00:00:00:00:00:00 on a vxlan device: is "
          "it for frames whose destination is known or unknown (known/unknown)?", "unknown")
    c.ask("Which field of the outer packet does the sender vary per inner flow, so "
          "that underlay routers can spread flows over several paths (two words)?",
          ["source port", "udp source port", "src port", "the source port"])
    c.ask("Which addresses does the core router have to know routes for: the "
          "hosts' or the VTEPs' (hosts/vteps)?", ["vteps", "vtep", "the vteps"])
    c.ask("Without flood-list entries and without multicast, h1 sends an ARP "
          "request. Does it reach site B (yes/no)?", "no")
    c.ask("Command that shows which VTEP a MAC address was learned behind "
          "(two words, then the device)?", ["bridge fdb", "bridge fdb show", "bridge fdb show dev"])
