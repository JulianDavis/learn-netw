import random

from netlab.checks import capture, icmp, ipv4, ping

TITLE = "Fragmentation and path MTU"
REQUIRES = ["ip", "ping", "tcpdump"]

H1, R1, H2 = "10.4.4.2", "10.4.4.1", "10.4.41.2"


def build(net):
    h1, r1, r2, h2 = net.chain(["h1", "r1", "r2", "h2"],
                               ["10.4.4.0/24", "10.4.40.0/30", "10.4.41.0/24"])
    # The link between the routers is narrower than the Ethernet at either end.
    # How narrow changes from run to run; finding out is part of the lab.
    mtu = net.data["mtu"] = random.choice(range(1300, 1461, 20))
    r1.must(f"ip link set dev eth1 mtu {mtu}")
    r2.must(f"ip link set dev eth0 mtu {mtu}")


def _mtu(node, ifname):
    return (node.link(ifname) or {}).get("mtu")


def checks(net, c):
    h1, r1, r2 = net["h1"], net["r1"], net["r2"]
    mtu = net.data["mtu"]

    c.section("The network is as it was built")
    c.expect("the r1-r2 link still has its narrow MTU at both ends",
             _mtu(r1, "eth1") == mtu and _mtu(r2, "eth0") == mtu,
             "the narrow link is a fact of this network; work with it")
    c.expect("h1 eth0 still has MTU 1500", _mtu(h1, "eth0") == 1500,
             "lowering the interface MTU would also shrink packets to on-link neighbours")
    c.expect("h1 can still exchange full 1500-byte packets with r1",
             lambda: ping(h1, R1, size=1472))

    c.section("h1 never sends h2 a packet the path cannot carry")
    # Start from an empty PMTU cache: whatever h1 knows must come from its
    # routing table, not from an ICMP error it happened to receive earlier.
    h1.run("ip route flush cache")
    res = {}
    frames = capture(r1, "eth0", during=lambda: res.update(ok=ping(h1, H2, size=3000)))
    sizes = [p.total_len for p in map(ipv4, frames)
             if p and p.frame.pkttype != "outgoing" and p.src == H1 and p.dst == H2]
    c.expect("a 3000-byte ping from h1 to h2 gets its reply", res.get("ok"))
    c.expect("every packet of it that reached r1 already fits the narrow link",
             bool(sizes) and max(sizes) <= mtu,
             f"packet sizes seen arriving at r1: {sizes}")
    errors = [m for m in map(icmp, frames) if m and m.type == 3 and m.code == 4]
    c.expect("r1 had no reason to send 'fragmentation needed'", not errors,
             f"r1 sent {len(errors)}")

    c.section("What you measured")
    c.ask("Path MTU from h1 to h2, in bytes?", mtu, kind="int")
    c.ask("Largest ping -s value that reaches h2 with -M do?", mtu - 28, kind="int")
    c.ask("ICMP type and code of 'fragmentation needed', as type/code?",
          ["3/4", "3 / 4", "3 4"])
    c.ask("With an empty PMTU cache, how many packets leave h1 for one `ping -s 4000`?",
          3, kind="int")
    c.ask("In that capture, the fragment offset tcpdump prints for the last fragment?",
          2960, kind="int")
    c.ask("The offset field counts in units of how many bytes?", 8, kind="int")
    c.ask("Which node reassembles the fragments of h1's ping (h1/r1/r2/h2)?", "h2")
    c.ask("For how many seconds does Linux keep a learned path MTU by default?",
          600, kind="int")
    c.ask("Is DF set on the echo request of a plain `ping -s 100` (yes/no)?", "yes")
