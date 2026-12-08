import random
import time

from netlab.checks import capture, start_service, tcp

TITLE = "Writing a SYN scanner"
REQUIRES = ["ip", "gcc", "make", "ss", "tcpdump"]

H1, SRV = "10.6.3.2", "10.6.30.2"
NPORTS = 24


def build(net):
    h1, r1, srv = net.chain(["h1", "r1", "srv"], ["10.6.3.0/24", "10.6.30.0/24"])
    first = random.randrange(2000, 60000, 100)
    ports = list(range(first, first + NPORTS))
    special = random.sample(ports, 8)
    net.data.update(first=first, open=sorted(special[:4]), filtered=sorted(special[4:]))
    for port in net.data["open"]:
        start_service(srv, f"p{port}", port=port, mode="close")
    # A "filtered" port is one whose probes vanish: no SYN-ACK, no RST. Here srv
    # is kept from answering by a rule that discards the RSTs it generates for
    # these ports. (A firewall dropping the SYN looks the same from outside.)
    for i, port in enumerate(net.data["filtered"]):
        srv.must(f"ip rule add pref {100 + i} iif lo ipproto tcp sport {port} blackhole")


def show(net):
    first = net.data["first"]
    print(f"  scan {SRV}, ports {first} to {first + NPORTS - 1}")


def expected(net):
    first = net.data["first"]
    return {p: "open" if p in net.data["open"] else "filtered" if p in net.data["filtered"] else "closed"
            for p in range(first, first + NPORTS)}


def checks(net, c):
    binary = c.build("synscan")
    if not binary:
        return
    h1, srv = net["h1"], net["srv"]
    first, last = net.data["first"], net.data["first"] + NPORTS - 1
    want = expected(net)

    c.section(f"Scanning {SRV} ports {first}-{last}")
    res = {}

    def scan():
        t0 = time.monotonic()
        res["r"] = h1.run([binary, SRV, first, last], timeout=30)
        res["took"] = time.monotonic() - t0
    frames = capture(srv, "eth0", during=scan, settle=1.0)
    r = res["r"]
    c.expect("synscan exits 0 within 5 seconds", r.ok and res["took"] < 5,
             f"exit status {r.rc} after {res['took']:.1f}s\n{(r.err or r.out).strip()[-300:]}\n"
             "a filtered port costs a full timeout; there are 4 of them and 5 seconds")
    got = {}
    for line in r.out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit():
            got[int(parts[0])] = parts[1]
    lines = [l for l in r.out.splitlines() if l.strip()]
    c.expect(f"prints one 'PORT state' line for each of the {NPORTS} ports, in ascending order",
             [int(l.split()[0]) for l in lines if l.split()[0].isdigit()] == list(want) and len(lines) == NPORTS,
             "stdout was:\n" + r.out[-800:])
    for state in ("open", "closed", "filtered"):
        ports = [p for p in want if want[p] == state]
        wrong = [f"{p} reported {got.get(p, 'not at all')}" for p in ports if got.get(p) != state]
        c.expect(f"the {len(ports)} {state} ports are reported {state}", not wrong, "\n".join(wrong))

    c.section("On the wire")
    segs = [t for t in map(tcp, frames) if t]
    probes = [t for t in segs if t.ip.src == H1 and t.ip.frame.pkttype != "outgoing" and t.has(t.SYN)]
    per_port = {p: sum(1 for t in probes if t.dport == p) for p in want}
    c.expect("srv receives a SYN for every port in the range (and not a flood of them)",
             all(1 <= n <= 3 for n in per_port.values()),
             f"SYNs per port: {per_port}")
    c.expect("every probe is a bare SYN with a correct TCP checksum",
             bool(probes) and all(t.flags & 0x3F == t.SYN and t.checksum_ok for t in probes),
             "a probe must carry only the SYN flag")
    acks = [t for t in segs if t.ip.src == H1 and t.ip.frame.pkttype != "outgoing" and t.has(t.ACK)]
    c.expect("synscan never completes a handshake: no bare ACK leaves h1",
             not acks, f"saw {len(acks)} ACK segments from h1; a SYN scan must not send them")

    c.section("Understanding")
    c.ask("The flags byte of the answer from an open port (hex)?", 0x12, kind="hex")
    c.ask("The flags byte of the answer from a closed port (hex)?", 0x14, kind="hex")
    c.ask("A connect() scan completes the handshake and a SYN scan does not. Which "
          "system call on the server therefore never returns the scanner's connection?",
          ["accept", "accept()", "accept4", "accept4()"])
    c.ask("h1's own kernel also receives each SYN-ACK, for a connection it never "
          "opened. What does it send in reply (one word)?", ["rst", "reset"])
    c.ask("How many times does srv repeat a SYN-ACK that nobody answers "
          "(net.ipv4.tcp_synack_retries)?", 5, kind="int")
    c.ask("Which state does `ss` print on srv for a connection that has had its "
          "SYN answered and not yet its final ACK?", ["syn-recv", "syn_recv", "synrecv"])
    c.ask("IP protocol number of TCP (decimal)?", 6, kind="int")
    c.ask("A scan reports a port 'filtered'. Does that prove a firewall is "
          "dropping the probes (yes/no)?", "no")
    c.ask("Which nmap scan type (letter after -s) is this half-open scan?",
          ["s", "-ss", "ss"])
