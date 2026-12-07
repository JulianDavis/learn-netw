from netlab.checks import ping

TITLE = "Talking to the routing table over netlink"
REQUIRES = ["ip", "gcc", "make", "ping"]

GW = "10.5.5.1"
H2 = "10.5.50.2"
NEW = "10.5.50.0/24"            # the route the checks add with the learner's program
BAD_GW = "192.0.2.1"            # not on any network h1 is attached to


def build(net):
    h1, r1, h2 = net.chain(["h1", "r1", "h2"], ["10.5.5.0/24", "10.5.50.0/24"], routed=False)
    h2.must("ip route add default via 10.5.50.1")
    # h1 has no default route, and a main table with a bit of everything in it.
    h1.must(f"ip route add 10.5.51.0/24 via {GW}")
    h1.must("ip route add 10.5.52.0/25 dev eth0")           # on-link: no gateway
    h1.must(f"ip route add 10.5.53.7 via {GW}")             # a host route (/32)
    h1.must("ip route add blackhole 10.5.66.0/24")          # not a unicast route
    h1.must(f"ip route add 10.5.77.0/24 via {GW} table 77")  # not in table main


def expected(node):
    """The lines `rtnl dump` should print, built from what `ip` reports."""
    lines = []
    for r in node.routes("table", "main"):
        if r.get("type", "unicast") != "unicast":
            continue
        dst = r["dst"]
        if dst != "default" and "/" not in dst:
            dst += "/32"
        line = dst
        if r.get("gateway"):
            line += f" via {r['gateway']}"
        if r.get("dev"):
            line += f" dev {r['dev']}"
        lines.append(line)
    return sorted(lines)


def checks(net, c):
    binary = c.build("rtnl")
    if not binary:
        return
    h1 = net["h1"]
    # Remove what an earlier run of these checks added.
    h1.run(f"ip route del {NEW}")
    h1.run("ip route del default")

    def dump():
        r = h1.run([binary, "dump"], timeout=10)
        return r, sorted(l.strip() for l in r.out.splitlines() if l.strip())

    c.section("rtnl dump")
    r, got = dump()
    want = expected(h1)
    c.expect("exits 0", r.ok, (r.err or r.out).strip()[-500:])
    c.expect("prints exactly the unicast routes of table main",
             got == want, "expected (in any order):\n  " + "\n  ".join(want) +
             "\ngot:\n  " + "\n  ".join(got))
    c.expect("leaves out the local table, table 77 and the blackhole route",
             bool(got) and not any(x in l for l in got for x in ("10.5.77.", "10.5.66.", "127.", "/32 dev lo")))

    c.section("rtnl add")
    r = h1.run([binary, "add", NEW, GW], timeout=10)
    c.expect(f"`rtnl add {NEW} {GW}` exits 0", r.ok, (r.err or r.out).strip()[-500:])
    routes = h1.routes(NEW)
    c.expect("the kernel now has that route, via the gateway, out of eth0",
             len(routes) == 1 and routes[0].get("gateway") == GW and routes[0].get("dev") == "eth0",
             f"ip route show {NEW}: {routes}")
    c.expect("it is marked as a static route (rtm_protocol RTPROT_STATIC)",
             bool(routes) and routes[0].get("protocol") == "static",
             f"protocol: {routes[0].get('protocol', 'none') if routes else 'no route'}")
    c.expect("h1 can now ping h2 through it", lambda: ping(h1, H2))
    _, got = dump()
    c.expect("rtnl dump shows the new route", f"{NEW} via {GW} dev eth0" in got)

    r = h1.run([binary, "add", "0.0.0.0/0", GW], timeout=10)
    c.expect("`rtnl add 0.0.0.0/0 ...` installs a default route",
             r.ok and any(x.get("dst") == "default" and x.get("gateway") == GW for x in h1.routes()),
             (r.err or r.out).strip()[-500:])
    _, got = dump()
    c.expect("which rtnl dump prints as 'default via 10.5.5.1 dev eth0'",
             f"default via {GW} dev eth0" in got)

    c.section("Errors come back in the acknowledgement")
    r = h1.run([binary, "add", NEW, GW], timeout=10)
    c.expect("adding the same route again fails: exit status 1 and 'File exists' on stderr",
             r.rc == 1 and "exists" in r.err.lower(),
             f"exit status {r.rc}, stderr: {r.err.strip() or '(empty)'}\n"
             "NLM_F_EXCL makes the kernel refuse; the errno is in the nlmsgerr")
    r = h1.run([binary, "add", "10.5.60.0/24", BAD_GW], timeout=10)
    c.expect("a gateway h1 cannot reach is refused: exit status 1, no route installed",
             r.rc == 1 and not h1.routes("10.5.60.0/24"),
             f"exit status {r.rc}, stderr: {r.err.strip() or '(empty)'}")

    c.section("Understanding")
    c.ask("Value of AF_NETLINK (decimal)?", 16, kind="int")
    c.ask("Message type number of RTM_GETROUTE (decimal)?", 26, kind="int")
    c.ask("Message type number of RTM_NEWROUTE (decimal)?", 24, kind="int")
    c.ask("To how many bytes are netlink messages and attributes aligned?", 4, kind="int")
    c.ask("Which message type ends a multipart dump (name)?", "nlmsg_done")
    c.ask("Which message type carries the acknowledgement of a request (name)?", "nlmsg_error")
    c.ask("rta_len of an RTA_GATEWAY attribute holding an IPv4 address?", 8, kind="int")
    c.ask("Are the fields of struct nlmsghdr in network or host byte order (network/host)?",
          "host")
