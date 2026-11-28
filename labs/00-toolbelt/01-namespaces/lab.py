from netlab.checks import ping

TITLE = "Network namespaces and veth pairs"
REQUIRES = ["ip", "ping"]


def build(net):
    # Nothing is created: the learner builds red and blue by hand.
    net.adopt("red")
    net.adopt("blue")


def checks(net, c):
    red, blue = net["red"], net["blue"]
    c.expect("namespace red exists", red.exists(), "ip netns add red")
    c.expect("namespace blue exists", blue.exists(), "ip netns add blue")
    c.expect("veth-red is in red", lambda: red.link("veth-red") is not None)
    c.expect("veth-blue is in blue", lambda: blue.link("veth-blue") is not None)
    c.expect("veth-red and veth-blue are two ends of one veth pair",
             lambda: (red.link("veth-red") or {}).get("linkinfo", {}).get("info_kind") == "veth"
             and (red.link("veth-red") or {}).get("link_index") == (blue.link("veth-blue") or {}).get("ifindex"))
    c.expect("red has 10.0.0.1/24", lambda: "10.0.0.1/24" in red.addrs("veth-red"))
    c.expect("blue has 10.0.0.2/24", lambda: "10.0.0.2/24" in blue.addrs("veth-blue"))
    c.expect("red can ping blue", lambda: ping(red, "10.0.0.2"))
    c.expect("blue can ping red", lambda: ping(blue, "10.0.0.1"))
    c.expect("red can ping its own address", lambda: ping(red, "10.0.0.1"),
             "which device carries traffic to a local address?")
