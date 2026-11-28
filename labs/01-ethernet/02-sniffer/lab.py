import time

from netlab.checks import eth_frame, inject, running

TITLE = "Receiving frames with AF_PACKET"
REQUIRES = ["ip", "ping", "gcc", "make"]

ETHERTYPE = 0x88B5
MARK = f"0x{ETHERTYPE:04x}"


def build(net):
    h1 = net.node("h1")
    h2 = net.node("h2")
    net.link(h1, h2, a_ip="10.1.1.1/24", b_ip="10.1.1.2/24")


def expected_line(kind, frame):
    def mac(b): return ":".join(f"{x:02x}" for x in b)
    return f"{kind} {mac(frame[6:12])} > {mac(frame[0:6])} {MARK} len {len(frame)}"


def checks(net, c):
    h1, h2 = net["h1"], net["h2"]
    m1, m2 = h1.mac("eth0"), h2.mac("eth0")

    binary = c.build("sniff")
    if not binary:
        return

    # Different payload sizes so every expected line is distinct.
    incoming = [
        ("host", eth_frame(m2, m1, ETHERTYPE, b"A" * 50)),
        ("broadcast", eth_frame("ff:ff:ff:ff:ff:ff", m1, ETHERTYPE, b"B" * 60)),
        ("multicast", eth_frame("01:00:5e:00:00:fb", m1, ETHERTYPE, b"C" * 70)),
        ("otherhost", eth_frame("02:00:00:00:99:99", m1, ETHERTYPE, b"D" * 80)),
    ]
    outgoing = ("outgoing", eth_frame(m1, m2, ETHERTYPE, b"E" * 90))

    with running(h2, [binary, "eth0"]) as p:
        early = p.early_exit
        if not early:
            inject(h1, "eth0", *[f for _, f in incoming])   # h2 receives these
            inject(h2, "eth0", outgoing[1])                 # h2 transmits this one
            time.sleep(0.5)
    lines = [" ".join(l.split()) for l in p.output.splitlines()]
    ours = [l for l in lines if MARK in l]

    c.expect("sniff eth0 keeps running until it is killed", not early, p.output.strip()[-600:])
    for kind, frame in incoming + [outgoing]:
        want = expected_line(kind, frame)
        if not lines:
            hint = "sniff printed nothing. Is stdout line-buffered? Was the frame received at all?"
        else:
            hint = "lines printed for the test frames:\n" + ("\n".join(ours[:8]) or "(none)")
        c.expect(f"prints: {want}", want in lines, hint)
    c.expect("prints exactly one line per frame", len(ours) == len(incoming) + 1,
             f"5 test frames were sent, {len(ours)} lines mention {MARK}")
