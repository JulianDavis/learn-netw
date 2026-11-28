from netlab.checks import capture, running, wait_for

TITLE = "Answering ARP: proxy ARP, gratuitous ARP and spoofing"
REQUIRES = ["ip", "gcc", "make", "ping"]

TARGET = "10.3.3.99"     # an address nobody owns; arpd answers for it
OTHER = "10.3.3.88"      # an address arpd must NOT answer for


def build(net):
    net.lan("sw1", {"h1": "10.3.3.1/24", "h2": "10.3.3.2/24", "h3": "10.3.3.3/24"})


def _arp_replies(frames):
    """(sender_ip, sender_mac) for every ARP reply in a capture."""
    out = []
    for f in frames:
        if f.ethertype != 0x0806 or len(f.payload) < 28:
            continue
        p = f.payload
        if int.from_bytes(p[6:8], "big") != 2:   # ARPOP_REPLY
            continue
        sha = ":".join(f"{b:02x}" for b in p[8:14])
        spa = ".".join(str(b) for b in p[14:18])
        out.append((spa, sha))
    return out


def _neigh_lladdr(node, ip):
    for e in node.neigh():
        if e.get("dst") == ip:
            return (e.get("lladdr") or "").lower()
    return None


def checks(net, c):
    binary = c.build("arpd")
    if not binary:
        return
    h1, h2 = net["h1"], net["h2"]
    h1mac = h1.mac("eth0").lower()

    h2.run(["ip", "neigh", "flush", "dev", "eth0"])

    with running(h1, [binary, "eth0", TARGET], startup=0.6) as p:
        frames = capture(h2, "eth0", during=lambda: (
            h2.run(["ping", "-n", "-c1", "-W1", TARGET], timeout=4),
            h2.run(["ping", "-n", "-c1", "-W1", OTHER], timeout=4),
        ), max_seconds=10)
        resolved = wait_for(lambda: _neigh_lladdr(h2, TARGET) == h1mac, timeout=2)

    c.expect("arpd started (did not exit immediately)", not p.early_exit, p.output.strip())

    replies = _arp_replies(frames)
    c.expect(f"arpd answered the request for {TARGET} with h1's MAC",
             (TARGET, h1mac) in replies,
             f"ARP replies seen on h2: {replies}")
    c.expect(f"h2's neighbour table now maps {TARGET} -> h1's MAC", resolved,
             f"h2 neigh for {TARGET}: {_neigh_lladdr(h2, TARGET)}")
    c.expect(f"arpd did NOT answer the request for {OTHER}",
             all(spa != OTHER for spa, _ in replies),
             f"a reply for {OTHER} should never appear: {replies}")

    c.section("Understanding")
    c.ask("ARP opcode your reply must carry (decimal)?", 2, kind="int")
    c.ask("Answering ARP for an address you don't own, to redirect a victim, "
          "is called ARP ___ (one word)?", ["spoofing", "poisoning"])
    c.ask("A router legitimately answering ARP for addresses on another segment "
          "is called ___ ARP (one word)?", "proxy")
    c.ask("Which sysctl decides whether an unsolicited reply may create a new "
          "cache entry?", "arp_accept")
    c.ask("Which switch feature validates ARP against a trusted table to stop "
          "spoofing (abbreviation)?", ["dai", "dynamic arp inspection"])
