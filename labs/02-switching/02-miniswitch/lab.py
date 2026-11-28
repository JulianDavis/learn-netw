from netlab.checks import capture, eth_frame, inject, ping, running
from netlab.core import LabError

TITLE = "Write a learning switch in C"
REQUIRES = ["ip", "ping", "gcc", "make"]

HOSTS = {"h1": "10.2.2.1/24", "h2": "10.2.2.2/24", "h3": "10.2.2.3/24"}
PORTS = ("p1", "p2", "p3")
BROADCAST = "ff:ff:ff:ff:ff:ff"
ETH_P_LAB = 0x88B5      # IEEE "local experimental" EtherType: nothing else uses it


def build(net):
    # No bridge: the learner's program does the switching.
    net.lan("sw1", HOSTS, bridge=None)


def marked(frames, marker):
    return [f for f in frames if f.ethertype == ETH_P_LAB and f.payload.startswith(marker)]


def probe(c, p, sw, h1, h2, h3):
    ip = {n: a.split("/")[0] for n, a in HOSTS.items()}
    m1, m2 = h1.mac("eth0"), h2.mac("eth0")

    c.expect("the ports are promiscuous while miniswitch runs",
             lambda: all((sw.link(x) or {}).get("promiscuity", 0) >= 1 for x in PORTS))
    ok = c.expect("h1 can ping h2", lambda: ping(h1, ip["h2"]))
    if not ok and p.poll() is not None:
        return      # it died on the first frame; the caller reports why
    c.expect("h2 can ping h3", lambda: ping(h2, ip["h3"]))
    c.expect("h3 can ping h1", lambda: ping(h3, ip["h1"]))

    def no_leak():
        ping(h1, ip["h2"])      # make sure both addresses are learned
        frames = capture(h3, "eth0", during=lambda: ping(h1, ip["h2"], count=2))
        return not [f for f in frames if f.ethertype == 0x0800 and {f.src, f.dst} == {m1, m2}]
    c.expect("once both are learned, h3 sees none of the h1-h2 echo traffic", no_leak,
             "known unicast is being flooded: does fdb_lookup() find what fdb_learn() stored?")

    def broadcast_once():
        marker = b"netlab-bcast"
        frame = eth_frame(BROADCAST, m1, ETH_P_LAB, marker.ljust(46, b"\0"))
        got = {}

        def at_h3():
            got["h3"] = capture(h3, "eth0", during=lambda: inject(h1, "eth0", frame))
        got["h2"] = capture(h2, "eth0", during=at_h3)
        n2, n3 = len(marked(got["h2"], marker)), len(marked(got["h3"], marker))
        if (n2, n3) != (1, 1):
            raise LabError(f"h2 received {n2} copies and h3 received {n3}; expected 1 and 1")
        return True
    c.expect("a broadcast from h1 reaches h2 and h3 exactly once each", broadcast_once)

    def local_stays_local():
        marker = b"netlab-local"
        frame = eth_frame(BROADCAST, "02:00:00:00:aa:aa", ETH_P_LAB, marker.ljust(46, b"\0"))
        frames = capture(h3, "eth0", during=lambda: inject(sw, "p2", frame))
        return not marked(frames, marker)
    c.expect("a frame another program transmits on p2 is not treated as received on p2",
             local_stays_local, "check sll_pkttype for PACKET_OUTGOING before learning or forwarding")


def checks(net, c):
    sw, h1, h2, h3 = (net[n] for n in ("sw1", "h1", "h2", "h3"))
    binary = c.build("miniswitch")
    if not binary:
        return
    with running(sw, [binary] + list(PORTS)) as p:
        if not p.early_exit:
            probe(c, p, sw, h1, h2, h3)
        alive = p.poll() is None
    tail = "\n".join(p.output.strip().splitlines()[-8:])
    c.expect("miniswitch is still running at the end", alive, tail or "it exited without printing anything")
    if alive:
        want = f"learned {h1.mac('eth0')} on p1"
        c.expect(f"it printed '{want}'", want in p.output,
                 "print exactly: learned <mac> on <port>   (lower-case hex, colon separated)")
