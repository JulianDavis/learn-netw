import re

from netlab.checks import capture, ipv4

TITLE = "TTL and writing traceroute"
REQUIRES = ["ip", "gcc", "make", "ping", "tcpdump"]

DST = "10.4.33.2"
# The address each hop answers from: the interface facing h1.
HOPS = ["10.4.3.1", "10.4.31.2", "10.4.32.2", DST]
HOP = re.compile(r"^(\d+) (\S+) [\d.]+ ms$")


def build(net):
    net.chain(["h1", "r1", "r2", "r3", "h2"],
              ["10.4.3.0/24", "10.4.31.0/30", "10.4.32.0/30", "10.4.33.0/24"])


def _parse(out):
    """[(ttl, address or '*'), ...] or None if any line is malformed."""
    hops = []
    for line in (l.strip() for l in out.splitlines() if l.strip()):
        m = HOP.match(line)
        if m:
            hops.append((int(m.group(1)), m.group(2)))
        elif re.match(r"^\d+ \*$", line):
            hops.append((int(line.split()[0]), "*"))
        else:
            return None
    return hops


def checks(net, c):
    binary = c.build("minitrace")
    if not binary:
        return
    h1, r1, r2 = net["h1"], net["r1"], net["r2"]

    c.section("The path to h2")
    res = {}
    frames = capture(r1, "eth0", during=lambda: res.update(
        r=h1.run([binary, DST], timeout=40)))
    r = res["r"]
    c.expect("minitrace exits 0 when it reaches the destination", r.ok,
             (r.err or r.out).strip()[-500:])
    c.expect("prints the four hops, in order, and stops at the destination",
             _parse(r.out) == list(enumerate(HOPS, start=1)),
             "expected:\n  " + "\n  ".join(f"{i} {a} <rtt> ms" for i, a in enumerate(HOPS, 1)) +
             "\ngot:\n  " + "\n  ".join(r.out.splitlines()))

    probes = [p for p in map(ipv4, frames)
              if p and p.frame.pkttype != "outgoing" and p.proto == 17 and p.dst == DST]
    c.expect("h1 sent one UDP probe per hop with TTL 1, 2, 3, 4",
             [p.ttl for p in probes] == [1, 2, 3, 4], f"TTLs seen at r1: {[p.ttl for p in probes]}")
    c.expect("each probe goes to UDP port 33434 + TTL",
             bool(probes) and all(int.from_bytes(p.payload[2:4], "big") == 33434 + p.ttl
                                  for p in probes),
             f"ports: {[int.from_bytes(p.payload[2:4], 'big') for p in probes]}")

    c.section("A hop that does not answer")
    # Drop every packet r2 itself originates towards h1's network (its ICMP
    # errors) while it keeps forwarding other routers' packets.
    r2.must("ip rule add pref 100 iif lo to 10.4.3.0/24 blackhole")
    try:
        r = h1.run([binary, DST], timeout=40)
    finally:
        r2.run("ip rule del pref 100")
    want = [(1, HOPS[0]), (2, "*"), (3, HOPS[2]), (4, HOPS[3])]
    c.expect("a silent router shows as '2 *' and the trace carries on past it",
             r.ok and _parse(r.out) == want,
             "got:\n  " + "\n  ".join(r.out.splitlines()))

    c.section("Giving up")
    r = h1.run([binary, DST, "2"], timeout=40)
    c.expect("with MAX_TTL 2 it prints two hops and exits 1",
             r.rc == 1 and _parse(r.out) == [(1, HOPS[0]), (2, HOPS[1])],
             f"exit status {r.rc}, stdout:\n  " + "\n  ".join(r.out.splitlines()))

    c.section("Understanding")
    c.ask("ICMP type of 'time exceeded' (decimal)?", 11, kind="int")
    c.ask("ICMP type and code of 'port unreachable', as type/code?", ["3/3", "3 / 3", "3 3"])
    c.ask("h1 sends with TTL 64. What TTL does the packet carry when h2 receives it?",
          61, kind="int")
    c.ask("Which socket option sets the TTL of outgoing packets (name)?", "ip_ttl")
    c.ask("Hop 2 answered from 10.4.31.2. Is that the address of r2's interface "
          "facing h1, or facing h2 (h1/h2)?", "h1")
    c.ask("Does a '*' for one hop prove that packets are being dropped there (yes/no)?", "no")
