from netlab.checks import ping

TITLE = "Break/fix: three hosts that cannot reach the server"
REQUIRES = ["ip", "ping"]

SERVER = "10.3.4.1"
WRONG_MAC = "02:00:00:00:de:ad"   # the bogus lladdr pinned on h3


def build(net):
    # h4 is deliberately given a /30 so the server is off-link for it.
    sw, _ = net.lan("sw1", {
        "h1": "10.3.4.1/24",
        "h2": "10.3.4.2/24",
        "h3": "10.3.4.3/24",
        "h4": "10.3.4.4/30",
    })
    # Plant one fault per client.
    net["h2"].must("ip link set dev eth0 arp off")                 # fault A
    net["h3"].must(f"ip neigh replace {SERVER} lladdr {WRONG_MAC} "  # fault B
                   "dev eth0 nud permanent")
    # fault C (h4's /30) is already in place from the addresses above.


def _noarp(node):
    return "NOARP" in (node.link("eth0") or {}).get("flags", [])


def _bad_permanent(node, ip, right_mac):
    """True if node pins `ip` PERMANENT to a MAC that is not right_mac."""
    for e in node.neigh():
        if e.get("dst") == ip and "permanent" in (e.get("state") or []):
            if (e.get("lladdr") or "").lower() != right_mac.lower():
                return True
    return False


def checks(net, c):
    h1, h2, h3, h4 = net["h1"], net["h2"], net["h3"], net["h4"]
    h1mac = h1.mac("eth0")

    c.section("Faults are actually fixed (not worked around)")
    c.expect("h2: ARP is re-enabled on eth0 (NOARP flag gone)", lambda: not _noarp(h2),
             "the fix is to turn ARP back on, not to add a static entry")
    c.expect("h3: no PERMANENT entry pins the server to the wrong MAC",
             lambda: not _bad_permanent(h3, SERVER, h1mac),
             "delete or correct the bad static neighbour entry")
    c.expect("h4: eth0 is on a /24 (server is now on-link)",
             lambda: any(a.startswith("10.3.4.4/") and a.endswith("/24") for a in h4.addrs("eth0")),
             "the server is at 10.3.4.1; a /30 at .4 cannot reach it")

    c.section("Connectivity restored")
    for name, node in (("h2", h2), ("h3", h3), ("h4", h4)):
        ip = node.addrs("eth0")[0].split("/")[0] if node.addrs("eth0") else "?"
        c.expect(f"{name} can ping the server", lambda n=node: ping(n, SERVER))
        c.expect(f"server can ping {name}", lambda a=ip: ping(h1, a))

    c.section("Understanding")
    c.ask("Which command prints the kernel's actual next-hop decision for an "
          "address (e.g. 'ip route ___')?", "get")
    c.ask("Which interface flag means a device will not do ARP at all?", "noarp")
    c.ask("A neighbour entry in which state will the kernel never correct from "
          "ARP on its own?", "permanent")
