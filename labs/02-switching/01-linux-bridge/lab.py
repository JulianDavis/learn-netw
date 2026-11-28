import json

from netlab.checks import capture, ping

TITLE = "Learning, flooding and the forwarding table"
REQUIRES = ["ip", "bridge", "ping", "tcpdump"]

HOSTS = {"h1": "10.2.1.1/24", "h2": "10.2.1.2/24", "h3": "10.2.1.3/24"}
PORTS = ("p1", "p2", "p3")


def build(net):
    # Ports p1-p3 exist in sw1 but nothing bridges them: that is the learner's job.
    net.lan("sw1", HOSTS, bridge=None)


def fdb(sw):
    r = sw.run(["bridge", "-j", "fdb", "show", "br", "br0"])
    try:
        return json.loads(r.out) if r.ok else []
    except ValueError:
        return []


def checks(net, c):
    sw, h1, h2, h3 = (net[n] for n in ("sw1", "h1", "h2", "h3"))
    ip = {n: a.split("/")[0] for n, a in HOSTS.items()}
    m1, m2 = h1.mac("eth0"), h2.mac("eth0")

    c.section("The bridge")
    c.expect("br0 exists in sw1 and is a bridge",
             lambda: (sw.link("br0") or {}).get("linkinfo", {}).get("info_kind") == "bridge",
             "ip link add name br0 type bridge")
    for p in PORTS:
        c.expect(f"{p} is a port of br0", lambda p=p: (sw.link(p) or {}).get("master") == "br0",
                 f"ip link set dev {p} master br0")
    c.expect("br0 is up", lambda: "UP" in (sw.link("br0") or {}).get("flags", []))

    c.section("Forwarding")
    c.expect("h1 can ping h2", lambda: ping(h1, ip["h2"]))
    c.expect("h2 can ping h3", lambda: ping(h2, ip["h3"]))
    c.expect("h3 can ping h1", lambda: ping(h3, ip["h1"]))
    c.expect("the FDB has learned h1's MAC on p1",
             lambda: ping(h1, ip["h2"]) and any(e.get("mac") == m1 and e.get("ifname") == "p1" for e in fdb(sw)),
             "bridge fdb show br br0")

    def no_leak():
        ping(h1, ip["h2"])      # make sure both addresses are learned
        frames = capture(h3, "eth0", during=lambda: ping(h1, ip["h2"], count=2))
        return not [f for f in frames if f.ethertype == 0x0800 and {f.src, f.dst} == {m1, m2}]
    c.expect("with the FDB warm, h3 sees none of the h1-h2 echo traffic", no_leak,
             "the bridge is flooding known unicast: is ageing_time 0, or learning off on a port?")

    c.section("Questions")
    c.ask("Which port does the FDB show for h2's MAC?", "p2")
    c.ask("Default ageing time of a Linux bridge, in seconds?", 300, kind="int")
    c.ask("h1's neighbour cache is empty and it pings h2. Does h3 see the ARP request (yes/no)?", "yes")
    c.ask("In that same exchange, does h3 see the echo request (yes/no)?", "no",
          hint="by then the bridge has seen a frame from h2")
    c.ask("What is the term for a unicast frame whose destination is not in the FDB?",
          ["unknown unicast", "unknown-unicast"])
