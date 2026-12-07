import json

from netlab.checks import ping, wait_for

TITLE = "Loops and spanning tree"
REQUIRES = ["ip", "bridge", "ping", "tcpdump"]

SWITCHES = ("sw1", "sw2", "sw3")
IP = {"h1": "10.2.4.1", "h2": "10.2.4.2", "h3": "10.2.4.3"}
# Every inter-switch port: (switch, port name)
TRUNKS = [(f"sw{a}", f"to-sw{b}") for a in (1, 2, 3) for b in (1, 2, 3) if a != b]


def build(net):
    sw = {}
    for i in (1, 2, 3):
        sw[i], _ = net.lan(f"sw{i}", {f"h{i}": IP[f"h{i}"] + "/24"}, bridge=None)

    def mac(a, b):  # explicit, so no two ports of one switch share an address
        return f"02:00:00:00:{sw[a].idx:02x}:1{b}"

    # The sw2-sw3 link starts administratively down: no loop until the learner closes it.
    for a, b, up in ((1, 2, True), (1, 3, True), (2, 3, False)):
        net.link(sw[a], sw[b], a_if=f"to-sw{b}", b_if=f"to-sw{a}",
                 a_mac=mac(a, b), b_mac=mac(b, a), up=up)
    for i in (1, 2, 3):
        ports = ["p1"] + [f"to-sw{j}" for j in (1, 2, 3) if j != i]
        net.bridge(sw[i], "br0", ports, opts="stp_state 0")


def br_info(sw):
    return (sw.link("br0") or {}).get("linkinfo", {}).get("info_data", {})


def stp_id(sw, which):
    """'bridge_id' or 'root_id' of br0, read from sysfs.

    Not taken from `ip -d link show br0`: iproute2 6.1 prints the bridge's own
    ID in the root ID field there, so every bridge looks like the root.
    """
    r = sw.run(["cat", f"/sys/class/net/br0/bridge/{which}"])
    return r.out.strip() if r.ok else None


def port_state(sw, port):
    """STP state of a bridge port: forwarding, blocking, listening, learning, disabled."""
    state = (sw.link(port) or {}).get("linkinfo", {}).get("info_slave_data", {}).get("state")
    if state is None:
        r = sw.run(["bridge", "-j", "link", "show", "dev", port])
        try:
            state = json.loads(r.out)[0].get("state")
        except (ValueError, IndexError, AttributeError):
            state = None
    return state


def is_up(sw, port):
    flags = (sw.link(port) or {}).get("flags", [])
    return "UP" in flags and "LOWER_UP" in flags


def checks(net, c):
    sw = {n: net[n] for n in SWITCHES}
    h = {n: net[n] for n in IP}

    c.section("Configuration")
    for n in SWITCHES:
        c.expect(f"STP is enabled on {n}", lambda n=n: br_info(sw[n]).get("stp_state") in (1, 2),
                 "ip link set dev br0 type bridge stp_state 1")
    c.expect("all six inter-switch ports are up",
             lambda: all(is_up(sw[s], p) for s, p in TRUNKS),
             "the sw2-sw3 link needs both ends up")

    c.section("Spanning tree")

    def states():
        return {f"{s}:{p}": port_state(sw[s], p) for s, p in TRUNKS}

    def converged():
        st = list(states().values())
        return st.count("blocking") == 1 and st.count("forwarding") == 5

    ok = wait_for(converged, timeout=25, interval=0.5)
    c.expect("exactly one inter-switch port is blocking and the other five forward", ok,
             None if ok else "port states: " + ", ".join(f"{k} {v}" for k, v in states().items()))

    def root_is_sw3():
        want = stp_id(sw["sw3"], "bridge_id")
        return bool(want) and all(stp_id(sw[n], "root_id") == want for n in SWITCHES)
    c.expect("sw3 is the root bridge and all three switches agree",
             lambda: wait_for(root_is_sw3, timeout=10),
             "lower sw3's bridge priority: ip link set dev br0 type bridge priority 4096")
    c.expect("the blocking port is sw2's to-sw1",
             lambda: wait_for(lambda: port_state(sw["sw2"], "to-sw1") == "blocking", timeout=10))

    c.section("Reachability")
    c.expect("h1 can ping h2", lambda: wait_for(lambda: ping(h["h1"], IP["h2"]), timeout=10))
    c.expect("h2 can ping h3", lambda: wait_for(lambda: ping(h["h2"], IP["h3"]), timeout=5))
    c.expect("h3 can ping h1", lambda: wait_for(lambda: ping(h["h3"], IP["h1"]), timeout=5))

    c.section("Questions")
    c.ask("With default priorities, which switch was the root bridge?", "sw1")
    c.ask("With default priorities, which switch held the blocking port?", "sw3")
    c.ask("Destination MAC address of STP BPDUs?", "01:80:c2:00:00:00", kind="mac")
    c.ask("Which IP header field stops a routing loop, and has no Ethernet equivalent?",
          ["ttl", "time to live", "time-to-live", "hop limit"])
    c.ask("How many frames does it take to start a broadcast storm in a loop?", 1, kind="int")
