from netlab.checks import capture

TITLE = "Ethernet frames and MAC addresses"
REQUIRES = ["ip", "ping", "tcpdump", "gcc", "make"]

ETHERTYPE = 0x88B5      # IEEE 802 local experimental
PAYLOAD = "netlab 1.1 says hello"
BROADCAST = "ff:ff:ff:ff:ff:ff"


def build(net):
    h1 = net.node("h1")
    h2 = net.node("h2")
    net.link(h1, h2, a_ip="10.1.1.1/24", b_ip="10.1.1.2/24")


def send(h1, h2, binary, dst):
    """Run sendframe on h1 while capturing on h2. Returns (Result, frames it produced)."""
    out = {}

    def go():
        out["r"] = h1.run([binary, "eth0", dst, f"{ETHERTYPE:04x}", PAYLOAD])

    frames = capture(h2, "eth0", during=go)
    return out["r"], [f for f in frames if f.ethertype == ETHERTYPE and f.pkttype != "outgoing"]


def checks(net, c):
    h1, h2 = net["h1"], net["h2"]
    m1, m2 = h1.mac("eth0"), h2.mac("eth0")

    c.section("MAC address bits")
    c.ask("01:00:5e:00:00:fb - unicast or multicast?", "multicast")
    c.ask("3c:52:82:aa:bb:cc - unicast or multicast?", "unicast")
    c.ask("02:00:00:00:01:00 - universally or locally administered?",
          ["locally", "local", "locally administered"])
    c.ask("33:33:00:00:00:01 - universally or locally administered?",
          ["locally", "local", "locally administered"],
          hint="look at bit 0x02 of the first byte")
    c.ask("Smallest type/length value that is an EtherType rather than a length (hex)?",
          0x0600, kind="hex")

    c.section("sendframe to h2's MAC")
    binary = c.build("sendframe")
    if not binary:
        return
    r, got = send(h1, h2, binary, m2)
    f = got[0] if got else None
    c.expect("sendframe exits 0", r.ok, (r.err or r.out).strip())
    c.expect("h2 receives exactly one frame with EtherType 0x88b5", len(got) == 1,
             f"captured {len(got)} such frames")
    c.expect("destination is h2's MAC", f is not None and f.dst == m2,
             f"saw {f.dst}, expected {m2}" if f else None)
    c.expect("source is h1's own MAC", f is not None and f.src == m1,
             f"saw {f.src}, expected {m1}" if f else None)
    c.expect("payload starts with the string from the command line",
             f is not None and f.payload.startswith(PAYLOAD.encode()),
             f"payload bytes: {f.payload[:32].hex()}" if f else None)
    c.expect("h2 classifies the frame as addressed to itself (pkttype host)",
             f is not None and f.pkttype == "host", f"pkttype {f.pkttype}" if f else None)

    c.section("sendframe to broadcast")
    r, got = send(h1, h2, binary, BROADCAST)
    f = got[0] if got else None
    c.expect("sendframe exits 0", r.ok, (r.err or r.out).strip())
    c.expect("h2 receives exactly one frame", len(got) == 1, f"captured {len(got)} such frames")
    c.expect("destination is ff:ff:ff:ff:ff:ff", f is not None and f.dst == BROADCAST,
             f"saw {f.dst}" if f else None)
    c.expect("h2 classifies it as broadcast", f is not None and f.pkttype == "broadcast",
             f"pkttype {f.pkttype}" if f else None)
