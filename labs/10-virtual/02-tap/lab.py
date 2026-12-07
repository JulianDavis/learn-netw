import random

from netlab.checks import capture, icmp, ping, running, wait_for

TITLE = "TAP: a host made of a program"
REQUIRES = ["ip", "bridge", "gcc", "make", "tcpdump"]

H1, H2 = "10.10.2.11", "10.10.2.12"


def build(net):
    net.lan("sw1", {"h1": f"{H1}/24", "h2": f"{H2}/24"})
    net.data.update(ip=f"10.10.2.{random.randrange(100, 250)}",
                    mac="02:7a:%02x:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(4)))


def show(net):
    d = net.data
    print(f"  h1 {H1} and h2 {H2} on switch sw1 (bridge br0)")
    print(f"  the host to add: {d['ip']} with Ethernet address {d['mac']}")
    print(f"    netlab sh sw1 ./bin/taphost tap0 {d['ip']} {d['mac']}")
    print("    netlab sh sw1 ip link set tap0 master br0")
    print("    netlab sh sw1 ip link set tap0 up")


def checks(net, c):
    binary = c.build("taphost")
    if not binary:
        return
    h1, h2, sw = net["h1"], net["h2"], net["sw1"]
    ip, mac = net.data["ip"], net.data["mac"]
    other = ip.rsplit(".", 1)[0] + ".99"

    with running(sw, [binary, "tap0", ip, mac], startup=0.6) as p:
        c.section("The device")
        info = sw.link("tap0") or {}
        c.expect("taphost keeps running and sw1 has an interface tap0",
                 not p.early_exit and bool(info), p.output[-300:] or "no tap0 on sw1")
        if p.early_exit or not info:
            return
        c.expect("it is an Ethernet device", info.get("link_type") == "ether",
                 f"link type {info.get('link_type')}: IFF_TAP, not IFF_TUN")
        # What the learner does by hand: plug it into the switch.
        sw.must("ip link set tap0 master br0")
        sw.must("ip link set tap0 up")

        c.section("ARP")
        h1.run("ip neigh flush dev eth0")
        res = {}
        frames = capture(h1, "eth0", during=lambda: res.update(ok=ping(h1, ip, count=2)))
        arp = [f for f in frames if f.pkttype != "outgoing" and f.ethertype == 0x0806
               and f.payload[6:8] == b"\x00\x02"]
        c.expect(f"h1's ARP request for {ip} is answered", bool(arp),
                 "an ARP request is a broadcast frame: the switch floods it to tap0 too")
        good = [f for f in arp if f.src == mac and f.payload[8:14].hex(":") == mac
                and ".".join(map(str, f.payload[14:18])) == ip
                and ".".join(map(str, f.payload[24:28])) == H1]
        c.expect(f"the reply says {ip} is at {mac}, in the ARP fields and as the frame's source",
                 bool(arp) and len(good) == len(arp),
                 f"replies seen: {[(f.src, f.payload[8:28].hex()) for f in arp]}")
        c.expect("h1's neighbour table has the entry",
                 lambda: any(n.get("dst") == ip and n.get("lladdr") == mac for n in h1.neigh()))

        c.section("Ping")
        replies = [m for f in frames if f.pkttype != "outgoing" and (m := icmp(f)) and m.type == 0]
        c.expect(f"h1 pings {ip} and gets answers", res["ok"])
        c.expect(f"from {ip} and {mac}, with valid checksums",
                 bool(replies) and all(m.ip.src == ip and m.ip.frame.src == mac and m.ip.header_ok
                                       and m.checksum_ok for m in replies),
                 f"h1 saw: {[(m.ip.frame.src, m) for m in replies] or 'no echo replies'}")
        c.expect("h2 can ping it as well", lambda: ping(h2, ip))

        c.section("Only its own address")
        frames = capture(h1, "eth0", during=lambda: ping(h1, other))
        c.expect(f"nobody answers ARP for {other}",
                 not any(f.ethertype == 0x0806 and f.payload[6:8] == b"\x00\x02" and f.pkttype != "outgoing"
                         for f in frames))
        c.expect("h1 and h2 still reach each other, and taphost is alive",
                 lambda: ping(h1, H2) and p.poll() is None)

    c.section("What it printed")
    lines = [l.strip() for l in p.output.splitlines() if l.strip()]
    c.expect("lines for the ARP request and the echo requests it answered",
             f"arp who-has {ip} tell {H1}" in lines and f"echo {H1} seq 1" in lines
             and f"echo {H2} seq 1" in lines and not any(other in l for l in lines),
             "it printed:\n" + "\n".join(lines[:10]))

    c.section("When the program exits")
    c.expect("tap0 is gone from the bridge", lambda: wait_for(lambda: not sw.link("tap0"), timeout=3))

    c.section("Understanding")
    c.ask("What is the first field of what read() returns from a TAP device "
          "(destination mac / ip header / preamble)?",
          ["destination mac", "destination", "dst mac", "destination address", "destination mac address"])
    c.ask("Does a frame read from a TAP device end with a frame check sequence (yes/no)?", "no")
    c.ask(f"Does sw1's own IP stack have the address {ip} (yes/no)?", "no")
    c.ask("tap0 has an Ethernet address of its own (ip link show tap0). Must the "
          "address your host answers with be the same (yes/no)?", "no")
    c.ask("The bridge learns addresses from frames arriving on a port. On which "
          "port does it learn your host's MAC?", "tap0")
    c.ask("A virtual machine's network card is usually the other end of which kind "
          "of device (tun/tap)?", "tap")
    c.ask("Which device would a routed VPN like WireGuard-in-userspace or OpenVPN "
          "in its default mode use (tun/tap)?", "tun")
