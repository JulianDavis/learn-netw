from netlab.checks import HERE, ping, start_service, tcp_probe

TITLE = "VRF and dummy interfaces"
REQUIRES = ["ip", "tcpdump"]

SITE_A, SITE_B = "10.10.7", "10.10.8"       # both customers use the same two networks
LOOP = "10.10.255.1"
PORT, MGMT = 8080, 2222
HOSTS = {"red-a": ("eth0", SITE_A), "red-b": ("eth1", SITE_B),
         "blue-a": ("eth2", SITE_A), "blue-b": ("eth3", SITE_B)}


def build(net):
    r1 = net.router("r1")
    for name, (_, site) in HOSTS.items():
        h = net.node(name)
        net.link(r1, h, b_ip=f"{site}.2/24")
        h.must(f"ip route add default via {site}.1")
        start_service(h, "web", greet=name, bind="0.0.0.0", port=PORT, backlog=64, mode="echo")
    start_service(r1, "mgmt", greet="r1-mgmt", bind="0.0.0.0", port=MGMT, backlog=64, mode="echo")


def show(net):
    print("  one router, two customers, the same addresses twice:")
    for name, (dev, site) in HOSTS.items():
        print(f"    r1 {dev} ---- {name:<7} {site}.2/24, default route via {site}.1")
    print("  r1's interfaces have no addresses yet")
    print(f"  every host runs a TCP service on port {PORT} that greets with the host's name;")
    print(f"  r1 runs a management service on port {MGMT}")
    print(f"  probe:  netlab sh red-a python3 {HERE / 'probe.py'} tcp {SITE_B}.2 {PORT}")


def vrf_of(r1, dev):
    return (r1.link(dev) or {}).get("master")


def checks(net, c):
    r1 = net["r1"]
    ra, rb, ba, bb = (net[n] for n in HOSTS)

    c.section("Two routing domains on r1")
    kinds = {l["ifname"]: (l.get("linkinfo") or {}).get("info_kind") for l in r1.links()}
    c.expect("r1 has VRF devices named red and blue", kinds.get("red") == "vrf" and kinds.get("blue") == "vrf",
             f"devices of kind vrf: {[n for n, k in kinds.items() if k == 'vrf'] or 'none'}")
    c.expect("eth0 and eth1 belong to red, eth2 and eth3 to blue",
             lambda: [vrf_of(r1, f"eth{i}") for i in range(4)] == ["red", "red", "blue", "blue"],
             f"masters: {[vrf_of(r1, f'eth{i}') for i in range(4)]}")

    c.section("Each customer reaches its own other site, at the same address")
    c.expect(f"red-a connects to {SITE_B}.2 and is greeted by red-b",
             lambda: tcp_probe(ra, f"{SITE_B}.2", PORT) == ("open", "hello from red-b"))
    c.expect(f"blue-a connects to {SITE_B}.2 and is greeted by blue-b",
             lambda: tcp_probe(ba, f"{SITE_B}.2", PORT) == ("open", "hello from blue-b"))
    c.expect("and back: red-b reaches red-a, blue-b reaches blue-a",
             lambda: tcp_probe(rb, f"{SITE_A}.2", PORT) == ("open", "hello from red-a")
             and tcp_probe(bb, f"{SITE_A}.2", PORT) == ("open", "hello from blue-a"))

    c.section(f"A loopback address for red: {LOOP}")
    c.expect("red-a and red-b can ping it", lambda: ping(ra, LOOP) and ping(rb, LOOP),
             "an address that belongs to the router rather than to one of its links: put it on a dummy "
             "interface, and put that in the VRF")
    c.expect("blue-a cannot: the address exists in red only", lambda: not ping(ba, LOOP))

    c.section("r1's own sockets")
    c.expect(f"from r1, `ping -I red {SITE_B}.2` works", lambda: ping(r1, f"{SITE_B}.2", iface="red"))
    c.expect("without naming a VRF it does not: the default table has no such route",
             lambda: not ping(r1, f"{SITE_B}.2"))
    c.expect(f"red-a can connect to r1's management service at {SITE_A}.1:{MGMT}",
             lambda: tcp_probe(ra, f"{SITE_A}.1", MGMT) == ("open", "hello from r1-mgmt"),
             "the service listens in the default VRF. A sysctl decides whether such a socket "
             "accepts connections that arrive in a VRF: net.ipv4.tcp_l3mdev_accept")

    c.section("Understanding")
    c.ask("Which `ip rule` (its name in `ip rule show`) sends lookups to a VRF's table?",
          ["l3mdev", "l3mdev-table", "from all lookup [l3mdev-table]", "lookup [l3mdev-table]"])
    c.ask("In which routing table does r1 keep the route for its own address "
          f"{SITE_A}.1 on eth0: local, or red's table (local/red)?", "red")
    c.ask("Which socket option binds a socket to a VRF (it is the one that binds "
          "to any device)?", "so_bindtodevice")
    c.ask("Is a dummy interface's link ever down because a cable was pulled (yes/no)?", "no")
    c.ask("Can red-a reach blue-b in your configuration (yes/no)?", "no")
    c.ask("What would let chosen routes cross from one VRF to the other: a route "
          "whose device is in the other VRF. What is that called (two words)?",
          ["route leaking", "route leak", "vrf leaking", "route-leaking"])
    c.ask("Does a VRF separate the neighbour (ARP) tables of its interfaces from "
          "those of other VRFs' interfaces? They are per interface anyway (yes/no).", "yes")
