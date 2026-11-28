from netlab.checks import ping

TITLE = "ARP and the neighbour table"
REQUIRES = ["ip", "ping"]


def build(net):
    # IPv6 left on so the NDP task can be observed; ARP turned off on both
    # eth0 so the learner must install static neighbour entries by hand.
    h1 = net.node("h1", ipv6=True)
    h2 = net.node("h2", ipv6=True)
    net.link(h1, h2, a_ip="10.3.1.1/24", b_ip="10.3.1.2/24")
    for n in (h1, h2):
        n.must("ip link set dev eth0 arp off")


def _noarp(node):
    info = node.link("eth0") or {}
    return "NOARP" in info.get("flags", [])


def _perm_to(node, ip, mac):
    for e in node.neigh():
        if e.get("dst") == ip and "permanent" in (e.get("state") or []):
            return (e.get("lladdr") or "").lower() == mac.lower()
    return False


def checks(net, c):
    h1, h2 = net["h1"], net["h2"]
    m1, m2 = h1.mac("eth0"), h2.mac("eth0")

    c.section("ARP must stay off")
    c.expect("h1 eth0 still has ARP disabled (NOARP flag)", lambda: _noarp(h1),
             "do not re-enable ARP; solve it with static neighbour entries")
    c.expect("h2 eth0 still has ARP disabled (NOARP flag)", lambda: _noarp(h2))

    c.section("Static neighbour entries")
    c.expect("h1 has a PERMANENT entry for 10.3.1.2 -> h2's MAC",
             lambda: _perm_to(h1, "10.3.1.2", m2),
             "ip neigh add 10.3.1.2 lladdr <h2 mac> dev eth0 nud permanent")
    c.expect("h2 has a PERMANENT entry for 10.3.1.1 -> h1's MAC",
             lambda: _perm_to(h2, "10.3.1.1", m1))

    c.section("Connectivity")
    c.expect("h1 can ping h2", lambda: ping(h1, "10.3.1.2"))
    c.expect("h2 can ping h1", lambda: ping(h2, "10.3.1.1"))

    c.section("What you saw")
    c.ask("ARP opcode for a request (decimal)?", 1, kind="int")
    c.ask("ARP opcode for a reply (decimal)?", 2, kind="int")
    c.ask("EtherType carrying ARP (hex)?", 0x0806, kind="hex")
    c.ask("Destination MAC of an ARP request?", "ff:ff:ff:ff:ff:ff", kind="mac")
    c.ask("Length in bytes of the ARP payload for Ethernet+IPv4 (decimal)?", 28, kind="int")
    c.ask("Which neighbour state means a request was sent but no reply has come yet?",
          "incomplete")
    c.ask("Which state is a hand-set entry that never expires?", "permanent")
    c.ask("To which kind of address is an IPv6 Neighbour Solicitation sent "
          "(answer: solicited-node multicast / broadcast / unicast)?",
          "solicited-node multicast")
