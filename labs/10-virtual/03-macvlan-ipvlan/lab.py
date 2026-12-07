from netlab.checks import ping

TITLE = "macvlan and ipvlan"
REQUIRES = ["ip", "tcpdump"]

HOST_A, PEER_A = "10.10.3.1", "10.10.3.9"
HOST_B, PEER_B = "10.10.4.1", "10.10.4.9"
C = {"c1": "10.10.3.11", "c2": "10.10.3.12", "c3": "10.10.4.11", "c4": "10.10.4.12"}


def build(net):
    net.lan("sw1", {"host": f"{HOST_A}/24", "peer": f"{PEER_A}/24"})
    net.lan("sw2", {"host": f"{HOST_B}/24", "peer2": f"{PEER_B}/24"})
    for name in C:              # the "containers": namespaces the learner creates
        net.adopt(name)


def show(net):
    print(f"  host eth0 {HOST_A} ---- sw1 ---- peer  {PEER_A}")
    print(f"  host eth1 {HOST_B} ---- sw2 ---- peer2 {PEER_B}")
    print("  to create, as namespaces of your own (ip netns add ...):")
    print(f"    c1 {C['c1']}/24 and c2 {C['c2']}/24: macvlan interfaces on host's eth0")
    print(f"    c3 {C['c3']}/24 and c4 {C['c4']}/24: ipvlan interfaces on host's eth1")


def kinds(node):
    return {(l.get("linkinfo") or {}).get("info_kind"): l for l in node.links()}


def mac_of(node, ip):
    """The MAC `node` has learned for `ip`, after pinging it."""
    ping(node, ip)
    return next((n.get("lladdr") for n in node.neigh() if n.get("dst") == ip), None)


def checks(net, c):
    host, peer, peer2 = net["host"], net["peer"], net["peer2"]
    c1, c2, c3, c4 = (net[n] for n in C)

    c.section("macvlan: c1 and c2 on host's eth0")
    for name, node in (("c1", c1), ("c2", c2)):
        link = kinds(node).get("macvlan")
        c.expect(f"{name} exists and has a macvlan interface in bridge mode with {C[name]}",
                 bool(link) and link["linkinfo"]["info_data"].get("mode") == "bridge"
                 and f"{C[name]}/24" in node.addrs(),
                 f"interfaces in {name}: {[(l['ifname'], (l.get('linkinfo') or {}).get('info_kind')) for l in node.links()] or 'none (does the namespace exist?)'}")
    c.expect("c1 can ping peer, out on the switch", lambda: ping(c1, PEER_A))
    c.expect("c1 and c2 can ping each other", lambda: ping(c1, C["c2"]) and ping(c2, C["c1"]))
    hmac = host.mac("eth0")
    macs = [mac_of(peer, C["c1"]), mac_of(peer, C["c2"])]
    c.expect("peer sees three different Ethernet addresses: host's, c1's and c2's",
             None not in macs and len({hmac, *macs}) == 3, f"host {hmac}, c1 and c2 as peer sees them: {macs}")

    c.section("The host and its own macvlan children")
    c.expect("host can ping c1 and c2", lambda: ping(host, C["c1"]) and ping(host, C["c2"]),
             "frames between the parent interface and its macvlans are never delivered.\n"
             "The host needs a macvlan interface of its own to talk to them")
    c.expect("host still reaches peer, and peer reaches host", lambda: ping(host, PEER_A) and ping(peer, HOST_A))

    c.section("ipvlan: c3 and c4 on host's eth1")
    for name, node in (("c3", c3), ("c4", c4)):
        link = kinds(node).get("ipvlan")
        c.expect(f"{name} exists and has an ipvlan interface in l2 mode with {C[name]}",
                 bool(link) and link["linkinfo"]["info_data"].get("mode") == "l2"
                 and f"{C[name]}/24" in node.addrs(),
                 f"interfaces in {name}: {[(l['ifname'], (l.get('linkinfo') or {}).get('info_kind')) for l in node.links()] or 'none'}")
    c.expect("c3 can ping peer2, and c3 and c4 each other",
             lambda: ping(c3, PEER_B) and ping(c3, C["c4"]) and ping(c4, C["c3"]))
    hmac = host.mac("eth1")
    macs = [mac_of(peer2, C["c3"]), mac_of(peer2, C["c4"])]
    c.expect("peer2 sees one Ethernet address for host, c3 and c4",
             {hmac, *macs} == {hmac}, f"host {hmac}, c3 and c4 as peer2 sees them: {macs}")

    c.section("Understanding")
    c.ask("Recreate c1's and c2's interfaces in macvlan mode `private`. Can c1 still "
          "ping c2 (yes/no)?", "no")
    c.ask("And can c1 still ping peer (yes/no)?", "yes")
    c.ask("In mode `vepa`, traffic from c1 to c2 is sent out on the wire. What must "
          "the external switch do for it to arrive (one word: the port mode)?",
          ["hairpin", "hairpinning", "reflective relay", "hairpin mode"])
    c.ask("A switch port allows one MAC address (port security). Which of the two "
          "device types still works behind it?", "ipvlan")
    c.ask("Which one lets each container get its own DHCP lease from a server "
          "that identifies clients by MAC address?", "macvlan")
    c.ask("In ipvlan mode l3, does c3 answer ARP requests from peer2 (yes/no)?", "no")
    c.ask("Can the same parent interface carry macvlan and ipvlan children at "
          "once (yes/no)? Try it.", "no")
