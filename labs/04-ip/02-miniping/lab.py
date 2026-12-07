import re
import subprocess
import time

from netlab.checks import capture, icmp

TITLE = "ICMP and writing ping"
REQUIRES = ["ip", "gcc", "make", "ping", "tcpdump"]

H2 = "10.4.20.2"        # behind r1, h1's default gateway
H3 = "10.4.21.2"        # behind r2, the other router on h1's LAN
R1 = "10.4.2.1"
NO_ROUTE = "10.4.99.1"  # r1 has no route for this
NOBODY = "10.4.20.77"   # on h2's LAN, but no host has it

REPLY = re.compile(r"^64 bytes from (\S+): icmp_seq=(\d+) ttl=(\d+) time=[\d.]+ ms$")


def build(net):
    r1, r2 = net.router("r1"), net.router("r2")
    net.lan("sw1", {"h1": "10.4.2.10/24", "r1": f"{R1}/24", "r2": "10.4.2.2/24"})
    h2, h3 = net.node("h2"), net.node("h3")
    net.link(r1, h2, a_ip="10.4.20.1/24", b_ip=f"{H2}/24")
    net.link(r2, h3, a_ip="10.4.21.1/24", b_ip=f"{H3}/24")
    # h1 knows only r1. r1 knows that h3's network is behind r2, which sits on
    # the same LAN as h1: the set-up for an ICMP redirect.
    net["h1"].must(f"ip route add default via {R1}")
    h2.must("ip route add default via 10.4.20.1")
    h3.must("ip route add default via 10.4.21.1")
    r1.must("ip route add 10.4.21.0/24 via 10.4.2.2")
    r2.must("ip route add 10.4.20.0/24 via 10.4.2.1")


def _lines(out):
    return [l.strip() for l in out.splitlines() if l.strip()]


def checks(net, c):
    binary = c.build("miniping")
    if not binary:
        return
    h1 = net["h1"]

    c.section("Echo request and reply")
    res = {}
    frames = capture(h1, "eth0", during=lambda: res.update(
        r=h1.run([binary, H2, "3"], timeout=10)))
    r = res["r"]
    c.expect("miniping exits 0 when replies arrive", r.ok, (r.err or r.out).strip()[-500:])

    sent = [m for m in map(icmp, frames)
            if m and m.ip.frame.pkttype == "outgoing" and m.type == 8 and m.ip.dst == H2]
    c.expect("h1 sent exactly 3 echo requests", len(sent) == 3, f"saw {len(sent)}")
    c.expect("each request carries a correct ICMP checksum",
             bool(sent) and all(m.checksum_ok for m in sent),
             "the checksum covers the ICMP header and payload, with the field itself taken as 0")
    c.expect("sequence numbers are 1, 2, 3 and the identifier stays the same",
             [m.seq for m in sent] == [1, 2, 3] and len({m.id for m in sent}) == 1,
             f"seq {[m.seq for m in sent]}, id {[m.id for m in sent]}")
    c.expect("each ICMP message is 64 bytes (8 header + 56 payload)",
             bool(sent) and all(len(m.ip.payload) == 64 for m in sent))

    got = [REPLY.match(l) for l in _lines(r.out)]
    c.expect("three '64 bytes from 10.4.20.2: icmp_seq=N ttl=63 time=... ms' lines",
             len(got) == 3 and all(got) and
             [(m.group(1), int(m.group(2)), int(m.group(3))) for m in got] ==
             [(H2, n, 63) for n in (1, 2, 3)],
             "stdout was:\n" + r.out)

    c.section("Only its own replies")
    # Every raw ICMP socket on the host receives every ICMP packet. Run the
    # real ping against r1 next to miniping: its replies must not be counted.
    noise = h1.popen(["ping", "-n", "-q", "-i", "0.01", "-c", "400", R1],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.2)
    try:
        r = h1.run([binary, H2, "3"], timeout=10)
    finally:
        noise.kill()
        noise.wait()
    lines = _lines(r.out)
    c.expect("with another ping running, still exactly one line per request",
             r.ok and len(lines) == 3 and all(REPLY.match(l) for l in lines) and
             [int(REPLY.match(l).group(2)) for l in lines] == [1, 2, 3],
             "match the identifier and sequence number of each reply\nstdout was:\n" + r.out)

    c.section("Errors and silence")

    def unreachable():
        want = f"From {R1} icmp_seq=1 Destination unreachable (code 0)"
        for _ in range(3):
            r = h1.run([binary, NO_ROUTE, "1"], timeout=5)
            if not r.ok and _lines(r.out) == [want]:
                return True
            time.sleep(1.2)     # r1 rate-limits the ICMP errors it sends to one host
        return False
    c.expect(f"no route at r1: prints 'From {R1} icmp_seq=1 Destination unreachable (code 0)', exits 1",
             unreachable,
             "parse the packet quoted inside the ICMP error to find your id and sequence")

    t0 = time.monotonic()
    r = h1.run([binary, NOBODY, "1"], timeout=6)
    took = time.monotonic() - t0
    c.expect("no answer at all: prints 'icmp_seq=1 timeout' after about a second, exits 1",
             not r.ok and _lines(r.out) == ["icmp_seq=1 timeout"] and 0.8 < took < 2.5,
             f"took {took:.1f}s, stdout was:\n{r.out}")

    c.section("Understanding")
    c.ask("ICMP type of an echo request (decimal)?", 8, kind="int")
    c.ask("ICMP type of an echo reply (decimal)?", 0, kind="int")
    c.ask("IP protocol number of ICMP (decimal)?", 1, kind="int")
    c.ask("ICMP type of a redirect (decimal)?", 5, kind="int")
    c.ask("Does the kernel fill in the ICMP checksum for you on a raw socket (yes/no)?", "no")
    c.ask("How many bytes of the offending packet's payload must an ICMP error "
          "quote at least?", 8, kind="int")
    c.ask(f"From `ip route get {H3}` on h1 after pinging h3: which flag marks a "
          "route learned from a redirect?", ["redirected", "<redirected>"])
