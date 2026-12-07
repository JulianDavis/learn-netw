import re
import time

from netlab.checks import ping, wait_for

TITLE = "Bonding: active-backup and LACP"
REQUIRES = ["ip", "tcpdump"]

H1, H2 = "10.10.5.1", "10.10.5.2"
A, B = "10.10.6.1", "10.10.6.2"


def build(net):
    h1, h2, sw = net.node("h1"), net.node("h2"), net.node("sw1")
    net.link(h1, sw, b_if="p1")
    net.link(h1, sw, b_if="p2")
    net.link(h2, sw, b_if="p3", a_ip=f"{H2}/24")
    net.bridge(sw, "br0", ["p1", "p2", "p3"])
    a, b = net.node("a"), net.node("b")
    net.link(a, b)
    net.link(a, b)


def show(net):
    print("  part 1:  h1 eth0 ---- p1 sw1 p3 ---- h2 " + H2)
    print("           h1 eth1 ---- p2")
    print(f"           h1 is to have bond0 (active-backup) over eth0 and eth1, with {H1}/24")
    print("  part 2:  a eth0 ---- eth0 b      two cables between two servers")
    print("           a eth1 ---- eth1 b")
    print(f"           both are to have bond0 (802.3ad) over eth0 and eth1: a {A}/24, b {B}/24")


def bond(node, attr, dev="bond0"):
    r = node.run(["cat", f"/sys/class/net/{dev}/bonding/{attr}"])
    return r.out.strip() if r.ok else ""


def ping_through(node, dst, action, count=30):
    """Ping `dst` ten times a second and call action() a second in. Returns how many of `count` were answered."""
    p = node.popen(["ping", "-n", "-i", "0.1", "-W", "1", "-c", str(count), dst],
                   stdout=-1, stderr=-3, text=True)
    time.sleep(1.0)
    action()
    out = p.communicate(timeout=count + 10)[0]
    m = re.search(r"(\d+) received", out)
    return int(m.group(1)) if m else 0


def checks(net, c):
    h1, h2, sw, a, b = (net[n] for n in ("h1", "h2", "sw1", "a", "b"))

    c.section("Part 1: active-backup")
    c.expect("h1 has bond0 in mode active-backup with eth0 and eth1 as its slaves",
             lambda: bond(h1, "mode").startswith("active-backup") and set(bond(h1, "slaves").split()) == {"eth0", "eth1"},
             f"mode: {bond(h1, 'mode') or 'no bond0'}; slaves: {bond(h1, 'slaves')}")
    c.expect(f"bond0 has {H1}/24 and h1 can ping h2", lambda: f"{H1}/24" in h1.addrs("bond0") and ping(h1, H2))
    active = bond(h1, "active_slave")
    c.expect("one slave is active", active in ("eth0", "eth1"), f"active_slave: {active or 'none'}")
    if active in ("eth0", "eth1"):
        port = "p1" if active == "eth0" else "p2"
        try:
            got = ping_through(h1, H2, lambda: sw.must(f"ip link set dev {port} down"))
            c.expect(f"the cable of the active slave ({active}) is pulled during 30 pings: "
                     "at most 5 are lost", got >= 25,
                     f"{got} of 30 answered\nwithout link monitoring (miimon) the bond never notices")
            c.expect("the other slave has taken over",
                     lambda: wait_for(lambda: bond(h1, "active_slave") not in ("", active), timeout=3),
                     f"active_slave: {bond(h1, 'active_slave')}")
        finally:
            sw.run(f"ip link set dev {port} up")
        c.expect("with the cable back, both slaves are up again",
                 lambda: wait_for(lambda: bond(h1, "mii_status") == "up" and ping(h1, H2), timeout=5))

    c.section("Part 2: 802.3ad (LACP)")
    for name, node in (("a", a), ("b", b)):
        c.expect(f"{name} has bond0 in mode 802.3ad with eth0 and eth1",
                 lambda node=node: bond(node, "mode").startswith("802.3ad")
                 and set(bond(node, "slaves").split()) == {"eth0", "eth1"},
                 f"mode: {bond(node, 'mode') or 'no bond0'}; slaves: {bond(node, 'slaves')}")
    c.expect("LACP has negotiated: a's aggregator holds two ports and knows its partner",
             lambda: wait_for(lambda: bond(a, "ad_num_ports") == "2"
                              and bond(a, "ad_partner_mac") not in ("", "00:00:00:00:00:00"), timeout=20, interval=0.5),
             f"ad_num_ports: {bond(a, 'ad_num_ports')}, ad_partner_mac: {bond(a, 'ad_partner_mac')}\n"
             "both ends must run 802.3ad; LACPDUs are exchanged once a second (fast) or every 30 s (slow)")
    c.expect("a can ping b", lambda: ping(a, B))
    try:
        got = ping_through(a, B, lambda: b.must("ip link set dev eth0 down"))
        c.expect("one of the two cables is pulled during 30 pings: at most 5 are lost", got >= 25,
                 f"{got} of 30 answered")
    finally:
        b.run("ip link set dev eth0 up")

    c.section("Understanding")
    c.ask("In active-backup mode, on how many slaves does the bond transmit at a time?", 1, kind="int")
    c.ask("Which Ethernet address do h1's eth0 and eth1 have once they are in the "
          "bond: their own, or the same one (own/same)?", "same")
    c.ask("After a failover h1 sends something so that the switch learns the address "
          "on the other port. What (two words)?", ["gratuitous arp", "gratuitous arps", "a gratuitous arp"])
    c.ask("EtherType of LACP frames (hex)?", 0x8809, kind="hex")
    c.ask("Does one TCP connection get faster when a second cable is added to an "
          "802.3ad bond (yes/no)?", "no")
    c.ask("Which bond option decides which slave a flow's packets leave by in "
          "802.3ad mode?", ["xmit_hash_policy", "xmit-hash-policy"])
    c.ask("Does 802.3ad work through sw1, the plain bridge of part 1, which does "
          "not speak LACP (yes/no)?", "no")
