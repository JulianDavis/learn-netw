import random
import sys
import time

from netlab.checks import HERE, capture, icmp, udp

TITLE = "UDP by hand"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

H1, H3, SRV = "10.6.1.10", "10.6.1.30", "10.6.10.2"
ECHO = 7                # srv echoes UDP datagrams sent to this port
CLOSED = 9              # nothing listens here


def build(net):
    r1 = net.router("r1")
    net.lan("sw1", {"h1": f"{H1}/24", "h3": f"{H3}/24", "r1": "10.6.1.1/24"})
    srv = net.node("srv")
    net.link(r1, srv, a_ip="10.6.10.1/24", b_ip=f"{SRV}/24")
    net.autoroute()
    srv.spawn([sys.executable, HERE / "udpsvc.py", "echo", ECHO], name="echo")


def _lines(out):
    return [l.strip() for l in out.splitlines() if l.strip()]


def checks(net, c):
    binary = c.build("udpcraft")
    if not binary:
        return
    h1, h3, srv = net["h1"], net["h3"], net["srv"]

    for msg in (f"netlab-{random.randrange(10**6):06d}", f"odd-{random.randrange(10**5):05d}"):
        sport = random.randrange(20000, 60000)
        c.section(f"A {len(msg)}-byte message from port {sport}")
        res = {}
        frames = capture(srv, "eth0", during=lambda: res.update(
            r=h1.run([binary, H1, sport, SRV, ECHO, msg], timeout=10)))
        r = res["r"]
        got = [u for u in map(udp, frames)
               if u and u.ip.frame.pkttype != "outgoing" and u.dport == ECHO and u.ip.src == H1]
        c.expect(f"srv receives exactly one datagram from {H1}:{sport} for port {ECHO}",
                 len(got) == 1 and got[0].sport == sport,
                 f"saw: {got or 'nothing'}\n{(r.err or r.out).strip()[-300:]}")
        u = got[0] if got else None
        c.expect("the IP total length and the UDP length field are right",
                 bool(u) and u.ip.total_len == 28 + len(msg) and u.length == 8 + len(msg),
                 u and f"IP total length {u.ip.total_len}, UDP length {u.length}, "
                 f"expected {28 + len(msg)} and {8 + len(msg)}")
        c.expect("the payload is the message, with nothing added",
                 bool(u) and u.data == msg.encode(), u and f"payload: {u.data!r}")
        c.expect("the UDP checksum is present and correct",
                 bool(u) and u.checksum_ok,
                 u and (f"checksum field 0x{u.checksum:04x}: " +
                        ("0 means 'no checksum'" if u.checksum == 0 else
                         "wrong. It covers the pseudo-header, the UDP header and the data")))
        c.expect("it left h1 with TTL 64 and DF set (63 after r1)",
                 bool(u) and u.ip.ttl == 63 and u.ip.df, u and f"ttl {u.ip.ttl}, DF {u.ip.df}")
        c.expect(f"udpcraft prints 'reply from {SRV}:{ECHO}: {msg}' and exits 0",
                 r.ok and _lines(r.out) == [f"reply from {SRV}:{ECHO}: {msg}"],
                 f"exit status {r.rc}, stdout:\n{r.out}")

    c.section("A port nobody listens on")

    def unreachable():
        for _ in range(3):
            r = h1.run([binary, H1, 40000, SRV, CLOSED, "anyone?"], timeout=10)
            if r.rc == 1 and _lines(r.out) == [f"port unreachable from {SRV}"]:
                return True
            time.sleep(1.2)     # srv rate-limits the ICMP errors it sends
        return False
    c.expect(f"prints 'port unreachable from {SRV}' and exits 1", unreachable,
             "the ICMP error quotes your IP and UDP headers: match them")

    c.section("A source address that is not yours")
    sport = random.randrange(20000, 60000)
    res = {}
    t0 = time.monotonic()
    frames = capture(h3, "eth0", during=lambda: res.update(
        r=h1.run([binary, H3, sport, SRV, ECHO, "not from h1"], timeout=10)))
    took = time.monotonic() - t0
    r = res["r"]
    echoed = [u for u in map(udp, frames)
              if u and u.ip.src == SRV and u.sport == ECHO and u.ip.dst == H3 and u.dport == sport]
    c.expect(f"sent with source {H3}: srv's answer goes to h3, which never asked",
             len(echoed) == 1 and echoed[0].data == b"not from h1",
             f"h3 saw: {echoed or 'no datagram from srv'}")
    c.expect("udpcraft itself hears nothing: prints 'no reply', exits 1",
             r.rc == 1 and _lines(r.out) == ["no reply"] and took < 4,
             f"exit status {r.rc}, took {took:.1f}s, stdout:\n{r.out}")
    reply = [m for m in map(icmp, frames)
             if m and m.ip.frame.pkttype == "outgoing" and m.type == 3 and m.code == 3]
    c.expect("h3's kernel answers the stray datagram with an ICMP port unreachable",
             bool(reply), "this one is the kernel's doing, not yours: check that h3 is up")

    c.section("Understanding")
    c.ask("Length of the UDP header in bytes?", 8, kind="int")
    c.ask("IP protocol number of UDP (decimal)?", 17, kind="int")
    c.ask("Length of the IPv4 pseudo-header in bytes?", 12, kind="int")
    c.ask("What does a UDP checksum field of 0 mean to an IPv4 receiver "
          "(valid/invalid/none)?", ["none", "no checksum"])
    c.ask("With IP_HDRINCL, does the kernel compute the IP header checksum for you (yes/no)?", "yes")
    c.ask("And the UDP checksum (yes/no)?", "no")
    c.ask("Which counter in `nstat -az` counts datagrams dropped for a bad UDP checksum?",
          ["udpincsumerrors"])
    c.ask("When the echo comes back to h1, no socket is bound to your source port. "
          "What does h1's kernel send to srv (three words)?",
          ["icmp port unreachable", "port unreachable icmp", "an icmp port unreachable"])
