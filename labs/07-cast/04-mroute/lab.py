import random
import sys

from netlab.checks import HERE, capture, running, udp

TITLE = "Multicast routing"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

S1, S2 = "10.7.4.11", "10.7.4.12"
RCV, OTHER = "10.7.40.2", "10.7.41.2"
MCAST = HERE / "mcast.py"


def build(net):
    r1 = net.router("r1")
    net.lan("sw1", {"s1": f"{S1}/24", "s2": f"{S2}/24", "r1": "10.7.4.1/24"})
    rcv, other = net.node("rcv"), net.node("other")
    net.link(r1, rcv, a_ip="10.7.40.1/24", b_ip=f"{RCV}/24")
    net.link(r1, other, a_ip="10.7.41.1/24", b_ip=f"{OTHER}/24")
    net.autoroute()
    a, b, c = (random.randrange(1, 255) for _ in range(3))
    net.data.update(group=f"239.{a}.{b}.{c}", other=f"239.{a}.{b}.{c ^ 1}",
                    port=random.randrange(20000, 60000))


def show(net):
    print(f"  group {net.data['group']}, UDP port {net.data['port']}")
    print("  r1: eth0 10.7.4.1 (LAN of s1 and s2), eth1 10.7.40.1 (rcv), eth2 10.7.41.1 (other)")
    print(f"  to send:     netlab sh s1 python3 {MCAST} send eth0 GROUP PORT TTL COUNT")
    print(f"  to receive:  netlab sh rcv python3 {MCAST} recv eth0 GROUP PORT")


def proc(node, name):
    """The data lines of /proc/net/<name> inside `node`, split into fields."""
    return [l.split() for l in node.run(["cat", f"/proc/net/{name}"]).out.splitlines()[1:] if l.split()]


def quad(hexword):
    """An address as /proc/net/ip_mr_cache prints it (%08X of a __be32) to dotted form."""
    b = bytes.fromhex(hexword)
    return ".".join(str(x) for x in (b[::-1] if sys.byteorder == "little" else b))


def cache(node):
    """Resolved forwarding entries: {(source, group): (in vif, [out vifs])}."""
    out = {}
    for f in proc(node, "ip_mr_cache"):
        if len(f) >= 7 and int(f[2]) >= 0:
            out[(quad(f[1]), quad(f[0]))] = (int(f[2]), sorted(int(o.split(":")[0]) for o in f[6:]))
    return out


def checks(net, c):
    binary = c.build("minimroute")
    if not binary:
        return
    r1, s1, s2, rcv, other = (net[n] for n in ("r1", "s1", "s2", "rcv", "other"))
    group, group2, port = net.data["group"], net.data["other"], net.data["port"]

    def send(node, g, ttl, count=3, text="data"):
        node.run([sys.executable, MCAST, "send", "eth0", g, port, ttl, count, text, 0.1])

    def arrivals(at, sender, g=group, ttl=8, count=3):
        """Datagrams for g seen arriving at node `at` while `sender` sends: [(source, ttl)]."""
        frames = capture(at, "eth0", during=lambda: send(sender, g, ttl, count))
        return [(u.ip.src, u.ip.ttl) for f in frames
                if f.pkttype != "outgoing" and (u := udp(f)) and u.ip.dst == g]

    with running(r1, [binary, "eth0", "eth1", group], startup=0.8) as p:
        c.section("Becoming the multicast router")
        vifs = {f[0]: f[1] for f in proc(r1, "ip_mr_vif")}
        c.expect("minimroute keeps running, and r1 has vif 0 on eth0 and vif 1 on eth1",
                 not p.early_exit and vifs == {"0": "eth0", "1": "eth1"},
                 f"/proc/net/ip_mr_vif lists: {vifs or 'no vifs'}\n{p.output[-300:] if p.early_exit else ''}")
        if p.early_exit:
            return
        c.expect("the kernel has multicast forwarding switched on (mc_forwarding)",
                 r1.sysctl("net.ipv4.conf.all.mc_forwarding") == "1")

        c.section(f"Forwarding {group} from eth0 to eth1")
        got = arrivals(rcv, s1)
        c.expect("three datagrams sent by s1 with TTL 8 all reach rcv, the first included, with TTL 7",
                 got == [(S1, 7)] * 3, f"rcv saw (source, TTL): {got or 'nothing'}\n"
                 "the kernel holds the first packet while it asks; adding the entry releases it")
        c.expect(f"the kernel has the entry ({S1}, {group}): in by vif 0, out by vif 1",
                 lambda: cache(r1).get((S1, group)) == (0, [1]),
                 f"resolved entries: {cache(r1) or 'none'}  (ip mroute show)")
        got = arrivals(rcv, s2)
        c.expect("a second sender, s2, is forwarded as well and gets an entry of its own",
                 got == [(S2, 7)] * 3 and cache(r1).get((S2, group)) == (0, [1]),
                 f"rcv saw: {got or 'nothing'}; entries: {cache(r1) or 'none'}")

        c.section("What must not be forwarded")
        got = arrivals(rcv, s1, ttl=1)
        c.expect("datagrams sent with TTL 1 stay on their own link", not got, f"rcv saw: {got}")
        got = arrivals(rcv, s1, g=group2)
        c.expect(f"another group ({group2}) is not forwarded and gets no entry",
                 not got and not any(g == group2 for _, g in cache(r1)),
                 f"rcv saw: {got or 'nothing'}; entries: {cache(r1) or 'none'}")
        got = arrivals(s1, rcv)
        c.expect("the group is not forwarded backwards, from eth1 to eth0",
                 not got and not any(src == RCV for src, _ in cache(r1)),
                 f"s1 saw: {got or 'nothing'}; entries: {cache(r1) or 'none'}\n"
                 "the kernel's question says which vif the packet arrived on")
        got = arrivals(other, s1)
        c.expect("other, on eth2, sees none of it", not got, f"other saw: {got}")

    c.section("Stopping")
    lines = [l.strip() for l in p.output.splitlines() if l.strip()]
    c.expect("minimroute printed one 'route SOURCE GROUP' line per entry it installed",
             sorted(lines) == sorted([f"route {S1} {group}", f"route {S2} {group}"]),
             "it printed:\n" + "\n".join(lines))
    c.expect("on SIGTERM it exits with status 0", p.returncode == 0, f"exit status {p.returncode}")
    c.expect("afterwards r1 has no vifs, no entries, and forwards no multicast",
             lambda: not proc(r1, "ip_mr_vif") and not cache(r1) and not arrivals(rcv, s1),
             f"vifs: {proc(r1, 'ip_mr_vif')}; entries: {cache(r1)}")

    c.section("Understanding")
    c.ask("For which IP protocol must the raw socket be opened before MRT_INIT is "
          "accepted (name)?", ["igmp", "ipproto_igmp", "2"])
    c.ask("errno of MRT_INIT when another process in the namespace already holds "
          "the routing socket (name)?", ["eaddrinuse", "98", "eaddrinuse (98)"])
    c.ask("Name of the message type the kernel sends when a packet matches no entry?",
          ["igmpmsg_nocache", "nocache"])
    c.ask("In such a message, which field of the IP header it imitates is always 0 "
          "(the header field's name)?", ["protocol", "proto", "the protocol field"])
    c.ask("s1 sends with TTL 2. With which TTL does the datagram reach rcv?", 1, kind="int")
    c.ask("While minimroute runs, set net.ipv4.ip_forward to 0 on r1 and send again. "
          "Is the group still forwarded (yes/no)?", "yes")
    c.ask("minimroute forwards whether or not anyone on eth1 has joined. Which protocol "
          "tells a real multicast router that a LAN has members?", "igmp")
    c.ask("Which protocol do multicast routers use among themselves to build these "
          "entries across a network (three letters)?", "pim")
