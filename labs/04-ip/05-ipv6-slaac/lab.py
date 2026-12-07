import ipaddress
import json
import sys

from netlab.checks import HERE, ping, wait_for

TITLE = "IPv6 addressing and SLAAC"
REQUIRES = ["ip", "ping", "tcpdump"]

PREFIX = ipaddress.ip_network("2001:db8:4:5::/64")
SRV = "2001:db8:4:6::10"


def build(net):
    r1 = net.router("r1", ipv6=True)
    net.node("sw1")     # the switch itself stays IPv4-only, so it adds no noise
    net.lan("sw1", {"h1": None, "h2": None, "r1": None}, ipv6=True)
    srv = net.node("srv", ipv6=True)
    net.link(r1, srv)
    r1.must("ip addr add 2001:db8:4:5::1/64 dev eth0")
    r1.must("ip addr add 2001:db8:4:6::1/64 dev eth1")
    srv.must(f"ip addr add {SRV}/64 dev eth0")
    srv.must("ip -6 route add default via 2001:db8:4:6::1")
    # h1 starts out deaf to router advertisements; h2 listens from the start.
    net["h1"].sysctl("net.ipv6.conf.eth0.accept_ra", 0)
    r1.spawn([sys.executable, "-u", HERE / "ra.py", "eth0", str(PREFIX), 4], name="ra")


def v6_addrs(node, ifname="eth0"):
    """IPv6 addresses of an interface as dicts from `ip -j -6 addr`."""
    r = node.run(["ip", "-j", "-6", "addr", "show", "dev", ifname])
    try:
        return json.loads(r.out)[0].get("addr_info", []) if r.ok else []
    except (ValueError, IndexError):
        return []


def eui64_iid(mac):
    """The modified EUI-64 interface identifier of a MAC, as an int."""
    b = bytearray(bytes.fromhex(mac.replace(":", "")))
    b[0] ^= 0x02                        # flip the universal/local bit
    return int.from_bytes(bytes(b[:3]) + b"\xff\xfe" + bytes(b[3:]), "big")


def iid(addr):
    return int(ipaddress.ip_address(addr)) & ((1 << 64) - 1)


def slaac(node):
    """Usable SLAAC addresses of eth0 inside the advertised prefix."""
    return [a["local"] for a in v6_addrs(node)
            if a.get("dynamic") and ipaddress.ip_address(a["local"]) in PREFIX
            and not a.get("tentative") and not a.get("dadfailed")]


def ra_default(node):
    r = node.run(["ip", "-j", "-6", "route", "show", "default"])
    try:
        routes = json.loads(r.out) if r.ok and r.out.strip() else []
    except ValueError:
        routes = []
    return any(x.get("protocol") == "ra" and x.get("gateway", "").startswith("fe80:")
               for x in routes)


def checks(net, c):
    h1, h2, srv = net["h1"], net["h2"], net["srv"]
    mac1, mac2 = h1.mac("eth0"), h2.mac("eth0")

    def mac_derived(node, mac):
        return [a["local"] for a in v6_addrs(node) if iid(a["local"]) == eui64_iid(mac)]

    # Advertisements arrive every few seconds and a new address spends a second
    # in duplicate address detection, so give the whole picture time to settle.
    wait_for(lambda: slaac(h1) and ra_default(h1) and slaac(h2) and not mac_derived(h2, mac2)
             and ping(h1, SRV) and ping(h2, SRV), timeout=10, interval=0.5)

    c.section("h1 configures itself from router advertisements")
    mine = slaac(h1)
    c.expect(f"h1 has a SLAAC address in {PREFIX}", bool(mine),
             "h1 ignores router advertisements: look at net.ipv6.conf.eth0.accept_ra")
    c.expect("its interface identifier is the modified EUI-64 of h1's MAC",
             any(iid(a) == eui64_iid(mac1) for a in mine), f"h1 has: {mine}")
    c.expect("h1 learned its default route from the RA (proto ra, via r1's link-local)",
             lambda: ra_default(h1))
    c.expect("h1 can ping srv", lambda: ping(h1, SRV))

    c.section("h2 does not put its MAC address in its IPv6 addresses")
    c.expect(f"h2 has a SLAAC address in {PREFIX}", lambda: bool(slaac(h2)))
    leaked = mac_derived(h2, mac2)
    c.expect("no address on h2 eth0, link-local or global, is derived from its MAC",
             not leaked, f"still EUI-64: {leaked}\nnet.ipv6.conf.eth0.addr_gen_mode, then "
             "take the interface down and up to drop the old addresses")
    c.expect("h2 can ping srv", lambda: ping(h2, SRV))

    c.section("What you saw")
    c.ask("ICMPv6 type of a Router Advertisement (decimal)?", 134, kind="int")
    c.ask("Destination address of an unsolicited Router Advertisement?", "ff02::1", kind="ip")
    c.ask("Hop limit a receiver insists on for neighbour discovery messages?", 255, kind="int")
    c.ask("Prefix every link-local address is taken from (as addr/len)?",
          ["fe80::/10", "fe80::/64"])
    c.ask("An address that is still being checked for duplicates carries which flag?",
          "tentative")
    c.ask("Which flag does `ip addr` show when the check found a duplicate?", "dadfailed")
    c.ask("Next Header value of the IPv6 Fragment extension header (decimal)?", 44, kind="int")
    c.ask("Smallest MTU a link must support to carry IPv6?", 1280, kind="int")
    c.ask("May a router fragment an IPv6 packet it forwards (yes/no)?", "no")
