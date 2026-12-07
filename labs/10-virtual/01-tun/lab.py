import random
import sys

from netlab.checks import capture, icmp, ping, running, wait_for

TITLE = "TUN: a network interface backed by a program"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

H1, R1 = "10.10.1.2", "10.10.1.1"


def build(net):
    h1, r1 = net.node("h1"), net.router("r1")
    net.link(h1, r1, a_ip=f"{H1}/24", b_ip=f"{R1}/24")
    h1.must(f"ip route add default via {R1}")
    net.data["prefix"] = f"10.10.{random.randrange(20, 250)}"


def show(net):
    print(f"  h1 {H1} ---- {R1} r1          h1's default route points to r1")
    print(f"  tunecho runs on r1; the network to put behind it: {net.data['prefix']}.0/24")
    print("    netlab sh r1 ./bin/tunecho tun0")
    print("    netlab sh r1 ip link set tun0 up")
    print(f"    netlab sh r1 ip route add {net.data['prefix']}.0/24 dev tun0")


def checks(net, c):
    binary = c.build("tunecho")
    if not binary:
        return
    h1, r1 = net["h1"], net["r1"]
    prefix = net.data["prefix"]
    a, b = (f"{prefix}.{x}" for x in random.sample(range(2, 250), 2))

    with running(r1, [binary, "tun0"], startup=0.6) as p:
        c.section("The device")
        info = r1.link("tun0") or {}
        c.expect("tunecho keeps running and r1 has an interface tun0",
                 not p.early_exit and bool(info), p.output[-300:] or "no tun0 on r1")
        if p.early_exit or not info:
            return
        c.expect("it is a layer 3 device: no Ethernet address, point-to-point",
                 info.get("link_type") == "none" and "POINTOPOINT" in info.get("flags", []),
                 f"link type {info.get('link_type')}, flags {info.get('flags')}\n"
                 "IFF_TUN gives an IP-level device; IFF_TAP would give an Ethernet one")
        # What the learner does by hand: bring it up, route a network into it.
        r1.must("ip link set tun0 up")
        r1.must(f"ip route add {prefix}.0/24 dev tun0")

        c.section(f"Answering for {prefix}.0/24")
        res = {}
        frames = capture(h1, "eth0", during=lambda: res.update(ok=ping(h1, a, count=2)))
        replies = [m for f in frames if f.pkttype != "outgoing" and (m := icmp(f)) and m.type == 0]
        c.expect(f"h1 pings {a} and gets answers", res["ok"],
                 "read() gives you the request; what you write() is received by r1 on tun0")
        c.expect("the answers come from the address that was pinged",
                 bool(replies) and all(m.ip.src == a and m.ip.dst == H1 for m in replies),
                 f"h1 saw: {replies or 'no echo replies'}")
        c.expect("with valid IP header and ICMP checksums",
                 bool(replies) and all(m.ip.header_ok and m.checksum_ok for m in replies))
        c.expect("and TTL 63: sent with 64, forwarded once by r1",
                 bool(replies) and all(m.ip.ttl == 63 for m in replies),
                 f"TTLs: {[m.ip.ttl for m in replies]}")
        c.expect(f"another address, {b}, with 1200 bytes of data, is answered too",
                 lambda: ping(h1, b, size=1200))

        c.section("Everything else is ignored")
        h1.run([sys.executable, "-c", "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
                f"[s.sendto(b'x' * n, ('{a}', 9)) for n in (0, 1, 50)]"])
        c.expect("after UDP datagrams into the tunnel, tunecho is alive and still answers",
                 lambda: p.poll() is None and ping(h1, a))

    c.section("What it printed")
    lines = [l.strip() for l in p.output.splitlines() if l.strip()]
    c.expect("one line per request, e.g. 'echo SRC > DST seq 1 len 56'",
             f"echo {H1} > {a} seq 1 len 56" in lines and f"echo {H1} > {b} seq 1 len 1200" in lines
             and not any("udp" in l.lower() for l in lines),
             "it printed:\n" + "\n".join(lines[:8]))

    c.section("When the program exits")
    c.expect("tun0 is gone, and the route with it",
             lambda: wait_for(lambda: not r1.link("tun0"), timeout=3) and not r1.routes(f"{prefix}.0/24"))

    c.section("Understanding")
    c.ask("Path of the device node a program opens to get a TUN or TAP device?", "/dev/net/tun")
    c.ask("Name of the ioctl that turns the open descriptor into an interface?", "tunsetiff")
    c.ask("Without IFF_NO_PI, how many bytes precede each packet?", 4, kind="int")
    c.ask("How many packets does one read() from the descriptor return?", 1, kind="int")
    c.ask("A packet the kernel *transmits* on tun0: does the program get it from "
          "read() or pass it to write()?", ["read", "read()"])
    c.ask(f"Give tun0 the address {prefix}.1/24 and ping {prefix}.1 from h1. Who "
          "answers: the kernel or tunecho (kernel/tunecho)?", "kernel")
    c.ask("Which flag in ifr_flags would make the device carry Ethernet frames instead?",
          ["iff_tap", "tap"])
    c.ask("Which ioctl makes the device outlive the program that created it?",
          ["tunsetpersist"])
