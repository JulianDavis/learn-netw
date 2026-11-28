from netlab.checks import capture, ping
from netlab.core import LabError

TITLE = "VLAN-aware bridging"
REQUIRES = ["ip", "bridge", "ping", "tcpdump"]

IP = {"h1": "10.2.3.1", "h2": "10.2.3.2", "h3": "10.2.3.3", "h4": "10.2.3.4"}


def build(net):
    sw1, _ = net.lan("sw1", {"h1": IP["h1"] + "/24", "h2": IP["h2"] + "/24"}, bridge=None)
    sw2, _ = net.lan("sw2", {"h3": IP["h3"] + "/24", "h4": IP["h4"] + "/24"}, bridge=None)
    # Explicit MACs: the defaults would repeat a host port's address on the trunk.
    net.link(sw1, sw2, a_if="trunk", b_if="trunk",
             a_mac=f"02:00:00:00:{sw1.idx:02x}:10", b_mac=f"02:00:00:00:{sw2.idx:02x}:10")
    for sw in (sw1, sw2):
        # VLAN filtering starts off, so all four hosts can reach each other.
        net.bridge(sw, "br0", ["p1", "p2", "trunk"], opts="vlan_filtering 0")


def filtering(sw):
    return (sw.link("br0") or {}).get("linkinfo", {}).get("info_data", {}).get("vlan_filtering")


def checks(net, c):
    sw1, sw2 = net["sw1"], net["sw2"]
    h = {n: net[n] for n in IP}
    mac = {n: h[n].mac("eth0") for n in IP}

    c.section("Configuration")
    c.expect("VLAN filtering is on in sw1", lambda: filtering(sw1) == 1,
             "ip link set dev br0 type bridge vlan_filtering 1")
    c.expect("VLAN filtering is on in sw2", lambda: filtering(sw2) == 1)

    c.section("Reachability")
    c.expect("h1 can ping h3 (VLAN 10)", lambda: ping(h["h1"], IP["h3"]))
    c.expect("h2 can ping h4 (VLAN 20)", lambda: ping(h["h2"], IP["h4"]))
    c.expect("h1 cannot ping h2 (different VLANs, same switch)", lambda: not ping(h["h1"], IP["h2"]))
    c.expect("h1 cannot ping h4 (different VLANs, across the trunk)", lambda: not ping(h["h1"], IP["h4"]))
    c.expect("h2 cannot ping h3", lambda: not ping(h["h2"], IP["h3"]))

    def tagged_on_trunk(a, b, vid):
        def run():
            ping(h[a], IP[b])       # resolve ARP first so the capture holds ICMP
            frames = capture(sw1, "trunk", during=lambda: ping(h[a], IP[b], count=2))
            icmp = [f for f in frames if f.ethertype == 0x0800 and {f.src, f.dst} == {mac[a], mac[b]}]
            if not icmp:
                raise LabError(f"no ICMP between {a} and {b} crossed the trunk")
            wrong = [f for f in icmp if f.vlan != vid]
            if wrong:
                raise LabError(f"expected a VLAN {vid} tag, saw {wrong[0]!r}")
            return True
        return run

    c.section("On the trunk")
    c.expect("h1-h3 traffic crosses the trunk tagged with VLAN 10", tagged_on_trunk("h1", "h3", 10))
    c.expect("h2-h4 traffic crosses the trunk tagged with VLAN 20", tagged_on_trunk("h2", "h4", 20))

    c.section("Questions")
    c.ask("Which flag puts a port's untagged incoming frames into a VLAN?", "pvid")
    c.ask("Which flag removes the tag from frames leaving a port?",
          ["untagged", "egress untagged"])
    c.ask("Which VLAN ID is every new bridge port a member of by default?", 1, kind="int")
    c.ask("h1 pings h2. Does h3 receive h1's ARP request (yes/no)?", "yes",
          hint="where is a VLAN 10 broadcast flooded?")
    c.ask("Does h2 receive it (yes/no)?", "no")
