import random
import sys
import time

from netlab.checks import HERE, capture, udp

TITLE = "Broadcast: finding devices without knowing their addresses"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

H1 = "10.7.1.10"            # the workstation, eth0 on the camera LAN
H1_B = "10.7.3.10"          # its eth1 on the controller LAN
FAR = "10.7.10.2"           # a station on the far side of r1
PORT = 4000
BCAST = "ff:ff:ff:ff:ff:ff"


def build(net):
    cams = sorted(random.sample(range(20, 250), 3))
    plc = random.randrange(20, 250)
    name = lambda kind: f"{kind}-{random.randrange(0x10000):04x}"
    devices = {f"cam{i + 1}": (f"10.7.1.{host}", name("cam")) for i, host in enumerate(cams)}
    devices["plc"] = (f"10.7.3.{plc}", name("plc"))
    devices["far"] = (FAR, name("nvr"))
    net.data["devices"] = devices

    r1 = net.router("r1")
    net.lan("sw1", {"h1": f"{H1}/24", "r1": "10.7.1.1/24",
                    **{n: f"{devices[n][0]}/24" for n in ("cam1", "cam2", "cam3")}})
    net.lan("sw2", {"h1": f"{H1_B}/24", "plc": f"{devices['plc'][0]}/24"})
    far = net.node("far")
    net.link(r1, far, a_ip="10.7.10.1/24", b_ip=f"{FAR}/24")
    net.autoroute()
    for node, (_, devname) in devices.items():
        net[node].spawn([sys.executable, HERE / "udpsvc.py", "device", PORT, devname], name="device")


def show(net):
    print("  h1: eth0 10.7.1.10 (camera LAN, default route via r1), eth1 10.7.3.10 (controller LAN)")
    print("  r1: eth0 10.7.1.1 (camera LAN), eth1 10.7.10.1 (towards far, 10.7.10.2)")
    print(f"  devices answer the datagram 'DISCOVER' on UDP port {PORT} with their name")


def _lines(out):
    return [l.strip() for l in out.splitlines() if l.strip()]


def listing(net, names):
    """What bfind should print when exactly these devices answer."""
    devs = sorted((net.data["devices"][n] for n in names),
                  key=lambda d: tuple(int(x) for x in d[0].split(".")))
    return [f"{ip} {name}" for ip, name in devs]


def checks(net, c):
    binary = c.build("bfind")
    if not binary:
        return
    h1, far, cam1 = net["h1"], net["far"], net["cam1"]
    cams = ("cam1", "cam2", "cam3")

    def run(node, *args):
        """Run bfind on `node` while sniffing at cam1. Returns (result, seconds, queries seen)."""
        res = {}

        def go():
            t0 = time.monotonic()
            res["r"] = node.run([binary, *args], timeout=10)
            res["took"] = time.monotonic() - t0
        frames = capture(cam1, "eth0", during=go)
        seen = [u for u in map(udp, frames)
                if u and u.ip.frame.pkttype != "outgoing" and u.dport == PORT]
        return res["r"], res["took"], seen

    def found(r, names):
        return r.ok and _lines(r.out) == listing(net, names)

    def report(r, names):
        return (f"exit status {r.rc}, stdout:\n{r.out}{r.err.strip()[-200:]}\nexpected:\n"
                + "\n".join(listing(net, names)))

    c.section("Limited broadcast: 255.255.255.255")
    r, took, seen = run(h1, "255.255.255.255")
    c.expect("bfind lists the three cameras, sorted by address, and exits 0",
             found(r, cams), report(r, cams))
    c.expect("it listens for the whole second instead of stopping at the first answer",
             0.9 <= took < 3, f"it ran for {took:.2f}s")
    c.expect("one query reaches cam1: Ethernet destination ff:ff:ff:ff:ff:ff, "
             "IP destination 255.255.255.255, payload 'DISCOVER'",
             len(seen) == 1 and seen[0].ip.frame.dst == BCAST and seen[0].ip.dst == "255.255.255.255"
             and seen[0].data == b"DISCOVER",
             f"cam1 saw: {[(u.ip.frame.dst, u) for u in seen] or 'nothing'}")
    c.expect("the device on the far side of r1 is not in the list: a router does not forward it",
             net.data["devices"]["far"][1] not in r.out)

    c.section("Directed broadcast: 10.7.1.255")
    r, took, seen = run(h1, "10.7.1.255")
    c.expect("the same three cameras answer", found(r, cams), report(r, cams))
    c.expect("on the wire: Ethernet destination still ff:ff:ff:ff:ff:ff, IP destination 10.7.1.255",
             len(seen) == 1 and seen[0].ip.frame.dst == BCAST and seen[0].ip.dst == "10.7.1.255",
             f"cam1 saw: {[(u.ip.frame.dst, u) for u in seen] or 'nothing'}")

    c.section("Choosing the link")
    r = h1.run([binary, "255.255.255.255", "eth1"], timeout=10)
    c.expect("`bfind 255.255.255.255 eth1` finds the controller on h1's second LAN, and only it",
             found(r, ["plc"]), report(r, ["plc"]))

    c.section("Unicast still works, silence is reported")
    r = h1.run([binary, net.data["devices"]["cam2"][0]], timeout=10)
    c.expect("sent to one camera's own address: that camera answers",
             found(r, ["cam2"]), report(r, ["cam2"]))
    r = h1.run([binary, "10.7.1.1"], timeout=10)
    c.expect("sent to r1, which runs no such service: no output, exit status 1",
             r.rc == 1 and not _lines(r.out), f"exit status {r.rc}, stdout:\n{r.out}")

    c.section("Across the router")
    r, took, seen = run(far, "10.7.1.255")
    c.expect("from far, `bfind 10.7.1.255` finds the three cameras: r1 forwards the directed broadcast",
             found(r, cams),
             report(r, cams) + "\nthis one is configuration on r1, not code: bc_forwarding")
    c.expect(f"cam1 receives far's query as a broadcast frame from {FAR}",
             any(u.ip.src == FAR and u.ip.frame.dst == BCAST and u.ip.dst == "10.7.1.255" for u in seen),
             f"cam1 saw: {[(u.ip.frame.dst, u) for u in seen] or 'nothing'}")
    r = far.run([binary, "255.255.255.255"], timeout=10)
    c.expect("a limited broadcast from far still stays on far's own link",
             not any(net.data["devices"][n][1] in r.out for n in cams),
             f"stdout:\n{r.out}")

    c.section("Understanding")
    c.ask("errno of sendto() to a broadcast address on a socket without SO_BROADCAST (name)?",
          ["eacces", "eacces (13)", "13"])
    c.ask("Which Ethernet destination address carries an IPv4 broadcast?", BCAST, kind="mac")
    c.ask("h1 has two interfaces. Which one does a datagram to 255.255.255.255 leave by "
          "when the socket is not bound to a device?", "eth0")
    c.ask("Does a router forward a packet addressed to 255.255.255.255 (yes/no)?", "no")
    c.ask("Before you changed r1, far's query for 10.7.1.255 reached r1. What did r1 do "
          "with it (forward/deliver/drop)? Delivering means handing it to r1's own sockets.",
          ["deliver", "delivered", "deliver it"])
    c.ask("Besides conf/all, on which of r1's interfaces must bc_forwarding be set for "
          "far's query: the one it arrives on or the one it leaves by (in/out)?",
          ["in", "arrives", "eth1", "the one it arrives on"])
    c.ask("Does IPv6 have broadcast addresses (yes/no)?", "no")
    c.ask("Linux does not answer a ping sent to a broadcast address. Which sysctl "
          "(last component of its name) decides that?", "icmp_echo_ignore_broadcasts")
