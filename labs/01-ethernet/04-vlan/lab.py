from netlab.checks import capture, ping

TITLE = "802.1Q VLAN tags"
REQUIRES = ["ip", "ping", "tcpdump"]

VLANS = (10, 20)


def build(net):
    h1 = net.node("h1")
    h2 = net.node("h2")
    net.link(h1, h2)    # a bare trunk: no addresses on eth0


def vlan_id(node, ifname):
    """VLAN id of a vlan-type interface, or None."""
    info = (node.link(ifname) or {}).get("linkinfo", {})
    if info.get("info_kind") != "vlan":
        return None
    return info.get("info_data", {}).get("id")


def tagged_icmp(h1, h2, vid):
    """VLAN ids seen on h2's eth0 for the IPv4 frames of a ping on VLAN `vid`."""
    frames = capture(h2, "eth0", during=lambda: ping(h1, f"10.1.{vid}.2"))
    return [f.vlan for f in frames if f.ethertype == 0x0800 and f.pkttype != "outgoing"]


def checks(net, c):
    h1, h2 = net["h1"], net["h2"]

    c.section("Tag format")
    c.ask("TPID of an 802.1Q tag (hex)?", 0x8100, kind="hex")
    c.ask("How many bytes does one 802.1Q tag add to a frame?", 4, kind="int")
    c.ask("How many usable VLAN IDs are there (0 and 4095 are reserved)?", 4094, kind="int")

    for vid in VLANS:
        c.section(f"VLAN {vid}")
        for n, node in ((1, h1), (2, h2)):
            ifname = f"eth0.{vid}"
            c.expect(f"{node.name} has {ifname}, a vlan device with id {vid}",
                     lambda node=node, ifname=ifname: vlan_id(node, ifname) == vid,
                     f"ip link add link eth0 name {ifname} type vlan id {vid}")
            c.expect(f"{node.name} {ifname} has 10.1.{vid}.{n}/24",
                     lambda node=node, ifname=ifname, n=n: f"10.1.{vid}.{n}/24" in node.addrs(ifname))
        c.expect(f"h1 can ping h2 on VLAN {vid}", lambda vid=vid: ping(h1, f"10.1.{vid}.2"))
        seen = tagged_icmp(h1, h2, vid)
        c.expect(f"on the trunk those packets carry VLAN id {vid}",
                 bool(seen) and all(v == vid for v in seen),
                 f"VLAN ids captured on h2 eth0: {seen or 'no IPv4 frames at all'}")

    c.section("From your captures on h2 during a VLAN 10 ping")
    c.ask("Frame length tcpdump -e reports for the echo request on eth0?", 102, kind="int")
    c.ask("Frame length tcpdump -e reports for the same request on eth0.10?", 98, kind="int")
    c.ask("EtherType your lab 1.2 sniffer prints for it on eth0 (hex)?", 0x0800, kind="hex",
          hint="where does the kernel keep the tag?")
    c.ask("Default MTU of eth0.10?", 1500, kind="int")
