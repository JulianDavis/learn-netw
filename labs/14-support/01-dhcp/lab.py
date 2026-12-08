import json
import random
import sys
import time

from netlab import dhcpd
from netlab.checks import HERE, capture, ping, udp
from netlab.core import STATE_DIR

TITLE = "DHCP: a client that obtains and applies a lease"
REQUIRES = ["ip", "gcc", "make"]

DHCPD = HERE / "dhcpd.py"
CONF = STATE_DIR / "dhcp-dhcpd.json"
LEASES = STATE_DIR / "dhcp-leases.json"
ROGUE_CONF = STATE_DIR / "rogue-dhcpd.json"
SERVER, GW1, GW2 = "10.14.1.2", "10.14.1.1", "10.14.2.1"
BROADCAST = "ff:ff:ff:ff:ff:ff"


def server_conf(net, faults=()):
    d = net.data
    pool = lambda n, router: {"net": f"10.14.{n}.0/24", "first": d["first"][n - 1], "count": 30,
                              "router": router, "dns": SERVER, "domain": d["domain"], "lease": d["lease"]}
    return {"iface": "eth0", "server": SERVER, "faults": list(faults), "leases": str(LEASES),
            "pools": [pool(1, GW1), pool(2, GW2)]}


def rogue_conf(net, faults=()):
    rogue = net.data["rogue"]
    return {"iface": "eth0", "server": rogue, "delay": 0.4, "faults": list(faults),
            "pools": [{"net": "10.14.1.0/24", "first": 20, "count": 20, "router": rogue, "dns": rogue,
                       "domain": "free-wifi.example", "lease": 86400}]}


def configure(net, *faults, rogue=()):
    CONF.write_text(json.dumps(server_conf(net, faults)))
    ROGUE_CONF.write_text(json.dumps(rogue_conf(net, rogue)))


def build(net):
    rogue = f"10.14.1.{random.randrange(200, 240)}"
    net.data.update(first=[random.randrange(60, 160), random.randrange(60, 160)],
                    domain=f"lab-{random.randrange(0x10000):04x}.example",
                    lease=random.choice([600, 900, 1200, 1800, 3600]), rogue=rogue)
    net.router("gw")
    net.lan("sw1", {"gw": f"{GW1}/24", "dhcp": f"{SERVER}/24", "rogue": f"{rogue}/24", "h1": None})
    net.lan("sw2", {"gw": f"{GW2}/24", "h2": None, "pc": None})
    net.autoroute()

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    LEASES.unlink(missing_ok=True)
    configure(net)
    net["dhcp"].spawn([sys.executable, DHCPD, "serve", CONF], name="dhcpd")
    # A second server that nobody asked for. It is slower than the real one.
    net["rogue"].spawn([sys.executable, DHCPD, "serve", ROGUE_CONF], name="dhcpd")
    net["gw"].spawn([sys.executable, DHCPD, "relay", "eth1", SERVER], name="relay")
    time.sleep(0.5)
    # A client that never stops asking, so that there is always an exchange to watch.
    net["pc"].spawn([sys.executable, DHCPD, "client", "eth0", "--loop", 6], name="dhcp-client")


def show(net):
    print("  LAN 1: h1 (you, no address), dhcp (the DHCP server, 10.14.1.2), gw (10.14.1.1),")
    print("         and one more machine that hands out addresses")
    print("  LAN 2: h2 (no address), pc (asks for a lease every 6 seconds), gw (10.14.2.1)")
    print("  there is no DHCP server on LAN 2: gw relays to 10.14.1.2")


def reset(node):
    node.run("ip route flush dev eth0")
    node.run("ip addr flush dev eth0")


def attempt(binary, node, sniff_on, sniff_if):
    """Run minidhcp on a node whose eth0 has just been emptied. Returns
    (result, seconds, what the client sent, what was sent to it)."""
    reset(node)
    mac = node.mac("eth0")
    res = {}

    def go():
        t0 = time.monotonic()
        res["r"] = node.run([binary, "eth0"], timeout=12)
        res["took"] = time.monotonic() - t0
    sent, got, junk = [], [], []
    for f in capture(sniff_on, sniff_if, during=go):
        u = udp(f)
        if not u:
            continue
        m = dhcpd.parse(u.data)
        if u.sport == 68 and f.src == mac:
            (sent if m else junk).append((u, m))
        elif m and u.sport == 67 and m.chaddr == mac and f.pkttype == "outgoing":
            got.append((u, m))
    res["junk"] = junk
    return res["r"], res["took"], sent, got, junk


def lease_of(node):
    try:
        return json.loads(LEASES.read_text()).get(node.mac("eth0"))
    except (OSError, ValueError):
        return None


def applied(node, want, router):
    """None if eth0 carries exactly `want`/24 and the default route goes via
    `router`; otherwise a description of what is there."""
    addrs = [a for a in node.addrs("eth0") if ":" not in a]
    default = [r for r in node.routes() if r.get("dst") == "default"]
    if addrs == [f"{want}/24"] and len(default) == 1 and default[0].get("gateway") == router:
        return None
    return (f"eth0 has {addrs or 'no address'}, expected {want}/24\n"
            f"default route: {[r.get('gateway') for r in default] or 'none'}, expected via {router}")


def checks(net, c):
    binary = c.build("minidhcp")
    if not binary:
        return
    h1, h2, srv, gw = net["h1"], net["h2"], net["dhcp"], net["gw"]
    d = net.data
    mac = h1.mac("eth0")
    configure(net)

    c.section("The exchange on the wire")
    r, took, sent, got, junk = attempt(binary, h1, srv, "eth0")
    disc = [(u, m) for u, m in sent if m.type == dhcpd.DISCOVER]
    reqs = [(u, m) for u, m in sent if m.type == dhcpd.REQUEST]
    offers = [m for u, m in got if m.type == dhcpd.OFFER and u.ip.src == SERVER]
    acks = [m for u, m in got if m.type == dhcpd.ACK and u.ip.src == SERVER]
    c.expect("`minidhcp eth0` on h1 exits 0 within 3 seconds", r.ok and took < 3,
             f"exit status {r.rc} after {took:.1f}s\n{r.out}{r.err.strip()[-300:]}")
    c.expect("it sends a DHCPDISCOVER from 0.0.0.0 port 68 to 255.255.255.255 port 67, "
             "in an Ethernet broadcast",
             bool(disc) and all(u.ip.src == "0.0.0.0" and u.ip.dst == "255.255.255.255" and u.dport == 67
                                and u.ip.frame.dst == BROADCAST for u, _ in disc),
             f"the server saw from h1: {[u for u, _ in sent] or 'nothing that parses as DHCP'}"
             + (f"\nand {len(junk)} datagram(s) from port 68 that are not a well-formed DHCP message "
                f"(240-byte header, cookie, options ending with 255): {junk[0][0].data[:64].hex()}..."
                if junk else ""))
    u, m = disc[0] if disc else (None, None)
    c.expect("the message: op 1, htype 1, hlen 6, your MAC in chaddr, at least 300 bytes",
             bool(m) and m.op == 1 and m.htype == 1 and m.hlen == 6 and m.chaddr == mac and m.length >= 300,
             f"op {m.op}, htype {m.htype}, hlen {m.hlen}, chaddr {m.chaddr} (h1 is {mac}), "
             f"{m.length} bytes" if m else "no DISCOVER")
    c.expect("the broadcast flag is set, so that the server answers to 255.255.255.255",
             bool(m) and m.flags & 0x8000 and bool(offers),
             f"flags 0x{m.flags:04x}; without the flag the server unicasts its OFFER to an "
             "address h1 does not have yet, and h1's IP layer drops it" if m else "no DISCOVER")
    u, q = reqs[0] if reqs else (None, None)
    c.expect("a DHCPREQUEST follows, broadcast, with the same xid, ciaddr 0.0.0.0, the offered "
             f"address in option 50 and {SERVER} in option 54",
             bool(q) and bool(offers) and u.ip.dst == "255.255.255.255" and q.xid == m.xid
             and q.ciaddr == "0.0.0.0" and q.ip(50) == offers[0].yiaddr and q.ip(54) == SERVER,
             f"REQUEST: {q!r} option 50 {q.ip(50)} option 54 {q.ip(54)}\nDISCOVER xid {m.xid:08x}, "
             f"offered {offers[0].yiaddr if offers else 'nothing'}" if q and m else
             f"h1 sent {[x for _, x in sent]}")
    c.expect("one DISCOVER and one REQUEST were enough", len(disc) == 1 and len(reqs) == 1,
             f"{len(disc)} DISCOVER, {len(reqs)} REQUEST")
    ack = acks[0] if acks else None
    want = [f"address {ack.yiaddr}", f"netmask {ack.ip(1)}", f"router {ack.ip(3)}", f"dns {ack.ip(6)}",
            f"lease {int.from_bytes(ack.options[51], 'big')}", f"server {ack.ip(54)}"] if ack else None
    c.expect("it prints the lease the DHCPACK carried",
             bool(want) and [l.strip() for l in r.out.splitlines() if l.strip()] == want,
             f"printed:\n{r.out}\nexpected:\n" + "\n".join(want or ["(the server sent no ACK)"]))

    c.section("The lease is applied")
    lease = lease_of(h1)
    c.expect(f"eth0 has the leased address with a /24 mask, and the default route goes via {GW1}",
             bool(lease) and applied(h1, lease, GW1) is None,
             applied(h1, lease, GW1) if lease else "the server has no lease for h1")
    c.expect(f"h1 reaches {GW2}, on the far side of the router", lambda: ping(h1, GW2))

    c.section("Replies that are not the answer")
    for fault, what in (
            ("wrong-xid", "an OFFER with another transaction ID arrives first"),
            ("wrong-mac", "an OFFER with your xid and another client's chaddr arrives first"),
            ("wrong-op", "a message with op 1 (a request) arrives first"),
            ("bad-cookie", "an OFFER without the magic cookie arrives first"),
            ("truncated", "an OFFER whose last option runs past the end of the datagram arrives first"),
            ("late-offer", "one more OFFER arrives between the REQUEST and the ACK")):
        configure(net, fault)
        r, took, sent, got, _ = attempt(binary, h1, srv, "eth0")
        asked = [m.ip(50) for _, m in sent if m.type == dhcpd.REQUEST]
        problem = applied(h1, lease, GW1)
        c.expect(f"{what}: the lease is still {lease}",
                 r.ok and problem is None and asked == [lease],
                 f"exit status {r.rc} after {took:.1f}s (negative: killed by a signal)\n"
                 f"it requested {asked or 'nothing'}\n{problem or ''}\n{r.out}{r.err.strip()[-200:]}")

    c.section("When the server says no, or nothing")
    configure(net, "nak-once")
    r, took, sent, got, _ = attempt(binary, h1, srv, "eth0")
    n_disc = sum(m.type == dhcpd.DISCOVER for _, m in sent)
    c.expect("the REQUEST is answered with DHCPNAK: minidhcp starts again with a DISCOVER and gets its lease",
             r.ok and n_disc >= 2 and applied(h1, lease, GW1) is None,
             f"exit status {r.rc}, {n_disc} DISCOVER sent\n{applied(h1, lease, GW1) or ''}\n{r.out}")
    configure(net, "silent", rogue=["silent"])
    r, took, sent, got, _ = attempt(binary, h1, srv, "eth0")
    n_disc = sum(m.type == dhcpd.DISCOVER for _, m in sent)
    c.expect("no server answers: four DISCOVERs a second apart, then exit status 1 and no address",
             r.rc == 1 and 3 <= n_disc <= 5 and 2.5 < took < 7 and not h1.addrs("eth0"),
             f"exit status {r.rc} after {took:.1f}s, {n_disc} DISCOVER sent, eth0 has "
             f"{h1.addrs('eth0') or 'no address'}")
    configure(net)

    c.section("Through a relay")
    r, took, sent, got, _ = attempt(binary, h2, gw, "eth1")
    lease2 = lease_of(h2)
    in_pool = bool(lease2) and lease2.startswith("10.14.2.")
    c.expect("`minidhcp eth0` on h2, where no server is: a lease from the pool for 10.14.2.0/24",
             r.ok and in_pool, f"exit status {r.rc} after {took:.1f}s; the server's lease for h2: {lease2}\n"
             f"{r.out}{r.err.strip()[-200:]}")
    c.expect(f"h2 has that address and a default route via {GW2}",
             in_pool and applied(h2, lease2, GW2) is None, applied(h2, lease2, GW2) if in_pool else "no lease")
    r, _, _, _, _ = attempt(binary, h1, srv, "eth0")
    c.expect("with a lease each, h1 and h2 reach each other",
             lambda: r.ok and in_pool and ping(h1, lease2) and ping(h2, lease))

    c.section("What you saw")
    c.ask("A second server on h1's LAN answers every DISCOVER too, later than the first. "
          "Which router does it offer?", d["rogue"], kind="ip")
    c.ask("Which domain name (option 15) does the real server hand out?", d["domain"])
    c.ask("Watch on dhcp while pc asks for a lease. Which address is in the giaddr field "
          "of the DISCOVER that arrives?", GW2, kind="ip")
    c.ask("From which UDP source port does the relay send it?", 67, kind="int")
    c.ask("Which value of option 53 makes a message a DHCPACK?", 5, kind="int")
    c.ask("The four bytes that follow the 236-byte BOOTP header, in hex?",
          ["63825363", "0x63825363", "63 82 53 63", "63:82:53:63"])
    c.ask("Run `python3 lib/netlab/dhcpd.py client eth0 --no-broadcast` on h1. The OFFER reaches "
          "eth0 and is dropped. Which counter in `nstat -az 'Ip*'` counts it?",
          ["IpInAddrErrors", "InAddrErrors"])
