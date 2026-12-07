import re

from netlab.checks import ping

TITLE = "Forwarding and static routes"
REQUIRES = ["ip", "ping", "tcpdump"]

HOSTS = {"h1": "10.5.1.10", "h2": "10.5.3.10", "h3": "10.5.2.10"}
ROUTERS = ("r1", "r2", "r3")


def build(net):
    # r1, r2 and r3 are ordinary namespaces: forwarding is off and they know
    # only their connected subnets. Turning them into routers is the lab.
    h1, h2, h3 = (net.node(h) for h in ("h1", "h2", "h3"))
    r1, r2, r3 = (net.node(r) for r in ROUTERS)
    net.link(h1, r1, a_ip="10.5.1.10/24", b_ip="10.5.1.1/24")       # r1 eth0
    net.link(r1, r2, a_ip="10.5.12.1/30", b_ip="10.5.12.2/30")      # r1 eth1, r2 eth0
    net.link(r2, r3, a_ip="10.5.23.1/30", b_ip="10.5.23.2/30")      # r2 eth1, r3 eth0
    net.link(r2, h3, a_ip="10.5.2.1/24", b_ip="10.5.2.10/24")       # r2 eth2
    net.link(r3, h2, a_ip="10.5.3.1/24", b_ip="10.5.3.10/24")       # r3 eth1
    h1.must("ip route add default via 10.5.1.1")
    h3.must("ip route add default via 10.5.2.1")
    h2.must("ip route add default via 10.5.3.1")


def checks(net, c):
    c.section("Forwarding")
    for r in ROUTERS:
        c.expect(f"{r} forwards IPv4 (net.ipv4.ip_forward = 1)",
                 lambda r=r: net[r].sysctl("net.ipv4.ip_forward") == "1")

    c.section("Every host reaches every other host")
    for a in HOSTS:
        for b in HOSTS:
            if a != b:
                c.expect(f"{a} can ping {b}", lambda a=a, b=b: ping(net[a], HOSTS[b]))

    out = net["h1"].run(["ping", "-n", "-c", "1", "-W", "1", HOSTS["h2"]]).out
    m = re.search(r"ttl=(\d+)", out)
    c.expect("h2's reply reaches h1 with TTL 61: three routers each took one off",
             bool(m) and int(m.group(1)) == 61, f"ttl seen: {m.group(1) if m else 'no reply'}")

    c.section("The links between the routers are routed too")
    c.expect("r1 can ping h2 (its packets leave from 10.5.12.1)",
             lambda: ping(net["r1"], HOSTS["h2"]),
             "h2's reply goes to 10.5.12.1: does r3 know where 10.5.12.0/30 is?")
    c.expect("r3 can ping h1 (its packets leave from 10.5.23.2)",
             lambda: ping(net["r3"], HOSTS["h1"]),
             "h1's reply goes to 10.5.23.2: does r1 know where 10.5.23.0/30 is?")

    c.section("No loop")
    out = net["h1"].run(["ping", "-n", "-c", "1", "-W", "1", "10.5.99.1"]).out
    c.expect("a packet for a network nobody has (10.5.99.1) is not passed round in circles",
             "Time to live exceeded" not in out,
             "two routers each use the other as default gateway: the packet bounces "
             "between them until its TTL runs out")

    c.section("Understanding")
    c.ask("Which sysctl makes a Linux host forward IPv4 packets (full name)?",
          ["net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding",
           "net/ipv4/ip_forward", "ip_forward"])
    c.ask("h1 pings h2 while r3 has no route back to 10.5.1.0/24. Which is the "
          "last node where tcpdump shows the echo request (r1/r2/r3/h2)?", "h2")
    c.ask("In that situation, does ping on h1 print an ICMP error, or nothing "
          "until it reports loss (error/nothing)?", "nothing")
    c.ask("Does forwarding a packet change its source or destination IP address (yes/no)?", "no")
    c.ask("Which header field does a router rewrite besides the TTL (one word)?", "checksum")
