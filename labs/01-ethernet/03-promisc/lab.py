import time

from netlab.checks import capture, ping, running, wait_for

TITLE = "NIC filters, promiscuous mode and offloads"
REQUIRES = ["ip", "bridge", "ping", "tcpdump", "ethtool", "gcc", "make"]

HOSTS = {"h1": "10.1.3.1/24", "h2": "10.1.3.2/24", "h3": "10.1.3.3/24"}
H2_IP = "10.1.3.2"


def build(net):
    sw, _ = net.lan("sw1", HOSTS)
    # No learning means every unicast frame is flooded to all ports: a hub.
    for i in range(1, len(HOSTS) + 1):
        sw.must(f"bridge link set dev p{i} learning off")


def promiscuity(node):
    return (node.link("eth0") or {}).get("promiscuity")


def otherhost_lines(output):
    return [l for l in output.splitlines() if l.split()[:1] == ["otherhost"]]


def checks(net, c):
    h1, h2, h3 = net["h1"], net["h2"], net["h3"]
    m2 = h2.mac("eth0")

    c.section("The switch floods like a hub")
    c.expect("h1 can ping h2", lambda: ping(h1, H2_IP))
    frames = capture(h3, "eth0", during=lambda: ping(h1, H2_IP))
    c.expect("h3 is handed h1's echo request to h2, classified otherhost",
             any(f.pkttype == "otherhost" and f.dst == m2 and f.ethertype == 0x0800 for f in frames),
             "the bridge ports in sw1 should have learning off (bridge -d link show)")

    c.section("Questions")
    c.ask("tcpdump -p on h3 (promiscuous mode off): does it still show the h1-to-h2 ping (yes/no)?", "yes",
          hint="what filters frames on a veth device?")
    c.ask("While sniff -p runs, does plain `ip link show eth0` list PROMISC (yes/no)?", "no")
    c.ask("Which kernel function drops the otherhost IPv4 packets h3 receives?",
          ["ip_rcv", "ip_rcv()", "ip_rcv_core", "ip_rcv_core()"])
    c.ask("sniff -p is running and you run `ip link set eth0 promisc on`. "
          "What promiscuity does ip -d link show now?", 2, kind="int")

    c.section("sniff without -p")
    binary = c.build("sniff")
    if not binary:
        return
    c.expect("eth0 on h3 starts with promiscuity 0", promiscuity(h3) == 0,
             "is tcpdump still running on h3, or is `promisc on` still set?")
    with running(h3, [binary, "eth0"]) as p:
        early = p.early_exit
        prom = promiscuity(h3)
        ping(h1, H2_IP)
        time.sleep(0.4)
    c.expect("sniff eth0 keeps running until it is killed", not early, p.output.strip()[-600:])
    c.expect("promiscuity stays 0", prom == 0, f"ip -d link reported promiscuity {prom}")
    c.expect("it prints otherhost lines anyway (veth has no hardware filter)",
             bool(otherhost_lines(p.output)), "expected lines starting with 'otherhost' during a ping h1 -> h2")

    c.section("sniff -p")
    with running(h3, [binary, "-p", "eth0"]) as p:
        early = p.early_exit
        info = h3.link("eth0") or {}
        ping(h1, H2_IP)
        time.sleep(0.4)
    c.expect("sniff -p eth0 keeps running until it is killed", not early, p.output.strip()[-600:])
    c.expect("ip -d link reports promiscuity >= 1 while it runs", (info.get("promiscuity") or 0) >= 1,
             f"promiscuity {info.get('promiscuity')}")
    c.expect("the interface flags still do not include PROMISC", "PROMISC" not in info.get("flags", []),
             "use PACKET_ADD_MEMBERSHIP on the socket, not SIOCSIFFLAGS")
    c.expect("it prints otherhost lines for the h1-to-h2 ping", bool(otherhost_lines(p.output)))
    c.expect("promiscuity drops back to 0 when sniff exits",
             lambda: wait_for(lambda: promiscuity(h3) == 0, timeout=2))
