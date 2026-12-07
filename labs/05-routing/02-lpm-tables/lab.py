import re

TITLE = "Longest-prefix match and the routing tables"
REQUIRES = ["ip", "ping", "tcpdump"]

R0 = "10.5.2.1"
# Each gateway answers pings for all of 10.52.0.0/16 and gives itself away by
# the initial TTL of its replies; h1 sees one less, because r0 forwards them.
GATEWAYS = {"gwa": ("10.5.21.2", 64), "gwb": ("10.5.22.2", 128), "gwc": ("10.5.23.2", 255)}
BY_TTL = {ttl - 1: name for name, (_, ttl) in GATEWAYS.items()}

WANT = [  # destination, who must answer
    ("10.52.1.1", "gwa"),
    ("10.52.15.255", "gwa"),
    ("10.52.16.1", "gwb"),
    ("10.52.22.1", "gwb"),
    ("10.52.31.254", "gwb"),
    ("10.52.32.1", "gwa"),
    ("10.52.20.5", "gwc"),
    ("10.52.20.127", "gwc"),
]
DROPPED = "10.52.20.129"
REJECTED = "10.52.21.9"


def build(net):
    r0 = net.router("r0")
    h1 = net.node("h1")
    net.link(h1, r0, a_ip="10.5.2.10/24", b_ip=f"{R0}/24")
    h1.must(f"ip route add default via {R0}")
    for i, (name, (addr, ttl)) in enumerate(GATEWAYS.items(), start=1):
        gw = net.node(name)
        net.link(r0, gw, a_ip=f"10.5.2{i}.1/30", b_ip=f"{addr}/30")
        # A `local` route for a whole prefix makes the node accept, and answer
        # for, every address in it.
        gw.must("ip route add local 10.52.0.0/16 dev lo")
        gw.must(f"ip route add default via 10.5.2{i}.1")
        gw.sysctl("net.ipv4.ip_default_ttl", ttl)
    r0.must(f"ip route add 10.52.0.0/16 via {GATEWAYS['gwa'][0]}")


def probe(h1, dst):
    """Ping dst from h1. Returns (name of the gateway that answered or None, ping's output)."""
    out = h1.run(["ping", "-n", "-c", "1", "-W", "1", dst]).out
    m = re.search(r"bytes from \S+ icmp_seq=1 ttl=(\d+)", out)
    return (BY_TTL.get(int(m.group(1))) if m else None), out


def checks(net, c):
    h1, r0 = net["h1"], net["r0"]

    c.section("Which gateway answers")
    for dst, want in WANT:
        got, _ = probe(h1, dst)
        c.expect(f"{dst} is answered by {want}", got == want, f"answered by: {got or 'nobody'}")

    c.section("Routes that are not next hops")
    got, out = probe(h1, DROPPED)
    c.expect(f"{DROPPED} is dropped without a word: no reply, no ICMP error",
             got is None and "From" not in out,
             "10.52.20.128/25 wants a blackhole route\n" + out.strip())
    got, out = probe(h1, REJECTED)
    c.expect(f"{REJECTED} is refused: r0 answers 'Destination Host Unreachable'",
             got is None and f"From {R0}" in out and "Host Unreachable" in out,
             "10.52.21.0/24 wants an unreachable route\n" + out.strip())

    c.section("A backup route")

    def backup():
        metric = {r.get("gateway"): r.get("metric", 0) for r in r0.routes("10.52.16.0/20")}
        main, spare = metric.get(GATEWAYS["gwb"][0]), metric.get(GATEWAYS["gwa"][0])
        return main is not None and spare is not None and spare > main
    c.expect("10.52.16.0/20 has a second route via gwa with a higher metric than the one via gwb",
             backup, "ip route add 10.52.16.0/20 via 10.5.21.2 metric 200")

    c.section("Understanding")
    c.ask("Priority of the rule that sends lookups to table main?", 32766, kind="int")
    c.ask("Which table is consulted first, before main (name)?", "local")
    c.ask("10.52.0.0/16 via gwa has metric 0; 10.52.16.0/20 via gwb has metric 500. "
          "Which gateway gets a packet for 10.52.17.1?", "gwb")
    c.ask("Which errno does a local sender get from a blackhole route (name)?", "einval")
    c.ask("ICMP code of 'host unreachable', which an unreachable route sends?", 1, kind="int")
    c.ask("ICMP code a prohibit route sends (ping calls it 'Packet filtered')?", 13, kind="int")
    c.ask("After your changes, how many different prefixes in r0's main table "
          "contain 10.52.20.200?", 4, kind="int")
    c.ask("Which file under /proc shows the kernel's route trie?",
          ["/proc/net/fib_trie", "fib_trie"])
