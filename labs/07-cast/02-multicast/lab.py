import random
import subprocess
import sys
import time
from contextlib import ExitStack

from netlab.checks import HERE, capture, igmp, running, udp, wait_for

TITLE = "IP multicast and IGMP"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

H1, H2, H3 = "10.7.2.1", "10.7.2.2", "10.7.2.3"
H4 = "10.7.20.4"            # on h2's second interface
MCAST = HERE / "mcast.py"


def build(net):
    net.lan("sw1", {"h1": f"{H1}/24", "h2": f"{H2}/24", "h3": f"{H3}/24"})
    net.lan("sw2", {"h2": "10.7.20.2/24", "h4": f"{H4}/24"})
    # The group has the top bit of its second byte set. That bit is not part
    # of the Ethernet address, so the group that differs only there shares it.
    a, b, c = random.randrange(129, 255), random.randrange(1, 255), random.randrange(1, 255)
    net.data.update(group=f"239.{a}.{b}.{c}", twin=f"239.{a - 128}.{b}.{c}",
                    port=random.randrange(20000, 60000))


def show(net):
    print(f"  group {net.data['group']}, UDP port {net.data['port']}")
    print("  h1, h2, h3 share a LAN on eth0; h2 has a second LAN on eth1, shared with h4")
    print("  no host has a default route or a route for multicast addresses")


def group_mac(group):
    o = [int(x) for x in group.split(".")]
    return f"01:00:5e:{o[1] & 0x7f:02x}:{o[2]:02x}:{o[3]:02x}"


def maddr(node, ifname):
    """Groups and link-layer multicast addresses `ifname` listens to."""
    return node.run(["ip", "maddr", "show", "dev", ifname]).out.split()


def checks(net, c):
    mcsend, mcrecv = c.build("mcsend"), c.build("mcrecv")
    if not mcsend or not mcrecv:
        return
    h1, h2, h3, h4 = (net[n] for n in ("h1", "h2", "h3", "h4"))
    group, twin, port = net.data["group"], net.data["twin"], net.data["port"]
    mac = group_mac(group)
    msgs = [f"one-{random.randrange(10**4):04d}", f"two-{random.randrange(10**4):04d}",
            f"three-{random.randrange(10**4):04d}"]

    def to_group(frames, g=group):
        return [u for u in map(udp, frames) if u and u.ip.dst == g and u.dport == port]

    with ExitStack() as stack:
        c.section(f"Joining {group} on h2's eth0")
        rx = []
        frames = capture(h2, "eth0", during=lambda: rx.extend(
            stack.enter_context(running(h2, [mcrecv, "eth0", group, port, 3], startup=0.6))
            for _ in range(2)), settle=1.0)
        c.expect("two mcrecv processes run side by side on h2, both bound to the same port",
                 not any(p.early_exit for p in rx),
                 "\n".join(p.output[-200:] for p in rx if p.early_exit) +
                 "\nSO_REUSEADDR, before bind()")
        reports = [m for m in map(igmp, frames) if m and m.ip.frame.pkttype == "outgoing" and m.joins(group)]
        c.expect("h2 announces the membership with an IGMP report",
                 bool(reports), f"IGMP sent by h2: {[m for m in map(igmp, frames) if m] or 'none'}")
        c.expect(f"h2's eth0 now listens to the group and to its Ethernet address {mac}",
                 lambda: group in maddr(h2, "eth0") and mac in maddr(h2, "eth0"),
                 h2.run("ip maddr show dev eth0").out)
        c.expect("the membership is on eth0 only, not on eth1",
                 lambda: group not in maddr(h2, "eth1"))

        c.section("Sending to the group")
        res = {}
        frames = capture(h2, "eth0", during=lambda: res.update(
            r=h1.run([mcsend, "eth0", group, port, 1, msgs[0]], timeout=10)))
        got = to_group(frames)
        c.expect("mcsend on h1 exits 0 and one datagram for the group reaches h2",
                 res["r"].ok and len(got) == 1 and got[0].data == msgs[0].encode(),
                 f"exit status {res['r'].rc} {res['r'].err.strip()[-200:]}\nh2 saw: {got or 'nothing'}")
        c.expect(f"its Ethernet destination is {mac}, derived from the group address",
                 bool(got) and got[0].ip.frame.dst == mac,
                 got and f"destination MAC {got[0].ip.frame.dst}")
        c.expect("TTL 1, as asked for on the command line",
                 bool(got) and got[0].ip.ttl == 1, got and f"TTL {got[0].ip.ttl}")

        c.section("What a receiver for this group must not print")
        # h2 also joins the twin group (same Ethernet address, same port) through
        # another program, and gets a unicast datagram on the same port.
        other = h2.popen([sys.executable, MCAST, "recv", "eth0", twin, port],
                         stdout=subprocess.DEVNULL)
        stack.callback(lambda: (other.kill(), other.wait()))
        wait_for(lambda: twin in maddr(h2, "eth0"), timeout=3)
        h1.run([sys.executable, MCAST, "send", "eth0", twin, port, 1, 1, "other-group"])
        h1.run([sys.executable, "-c",
                "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM)"
                f".sendto(b'unicast', ('{H2}', {port}))"])
        h4.run([sys.executable, MCAST, "send", "eth0", group, port, 1, 1, "other-link"])
        time.sleep(0.3)

        c.section("Two more senders")
        frames = capture(h2, "eth0", during=lambda: res.update(
            r=h3.run([mcsend, "eth0", group, port, 7, msgs[1]], timeout=10)))
        got = to_group(frames)
        c.expect("sent from h3 with TTL 7: it arrives with TTL 7 (nothing routed it)",
                 res["r"].ok and len(got) == 1 and got[0].ip.ttl == 7,
                 f"exit status {res['r'].rc}; h2 saw: {[(u, u.ip.ttl) for u in got] or 'nothing'}")
        frames = capture(h2, "eth0", during=lambda: (
            res.update(r=h2.run([mcsend, "eth0", group, port, 1, msgs[2]], timeout=10)),
            wait_for(lambda: all(p.poll() is not None for p in rx), timeout=3)), settle=1.0)
        c.expect("sent from h2 itself: the datagram goes out on the wire",
                 res["r"].ok and len(to_group(frames)) == 1, f"exit status {res['r'].rc}")

        c.section("Leaving")
        c.expect("both receivers exit 0 on their own after their third datagram",
                 all(p.poll() == 0 for p in rx),
                 f"exit statuses: {[p.poll() for p in rx]} (None: still running)")
        leaves = [m for m in map(igmp, frames) if m and m.ip.frame.pkttype == "outgoing" and m.leaves(group)]
        c.expect("when the last one leaves, h2 says so with IGMP",
                 bool(leaves), f"IGMP sent by h2: {[m for m in map(igmp, frames) if m] or 'none'}")
        c.expect("eth0 no longer lists the group",
                 lambda: wait_for(lambda: group not in maddr(h2, "eth0"), timeout=2))

    want = [f"{H1} {msgs[0]}", f"{H3} {msgs[1]}", f"{H2} {msgs[2]}"]
    for i, p in enumerate(rx, start=1):
        lines = [l.strip() for l in p.output.splitlines() if l.strip()]
        c.expect(f"receiver {i} printed the three datagrams sent to {group}, and nothing else",
                 lines == want,
                 "it printed:\n" + "\n".join(lines) + "\nexpected:\n" + "\n".join(want) +
                 f"\n('other-group' went to {twin}, 'unicast' to {H2}: what the socket is "
                 "bound to decides what it is handed)")

    c.section("Understanding")
    c.ask(f"Which Ethernet address do frames for {group} carry?", mac, kind="mac")
    c.ask(f"h2 was also made a member of {twin}. Do the two groups use the same "
          "Ethernet address (yes/no)?", "yes")
    c.ask("How many IPv4 groups share each multicast Ethernet address?", 32, kind="int")
    c.ask("TTL of a multicast datagram when the program sets no option?", 1, kind="int")
    c.ask("IP protocol number of IGMP (decimal)?", 2, kind="int")
    c.ask("To which address did h2 send its IGMPv3 membership reports?", "224.0.0.22", kind="ip")
    c.ask("These hosts have no route for multicast. errno of IP_ADD_MEMBERSHIP when "
          "neither an interface index nor an interface address is given (name)?",
          ["enodev", "19", "enodev (19)"])
    c.ask("Does a host have to be a member of a group to send to it (yes/no)?", "no")
    c.ask("Name of the IPv6 protocol that does IGMP's job (three letters)?", "mld")
