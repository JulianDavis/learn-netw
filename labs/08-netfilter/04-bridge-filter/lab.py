from netlab.checks import HERE, ping, start_service, tcp_probe
from netlab.core import LabError, sh

TITLE = "Filtering on a bridge"
REQUIRES = ["ip", "nft", "bridge", "tcpdump", "modprobe"]

H1, H2, CAM, FW_LAN = "10.8.4.11", "10.8.4.12", "10.8.4.30", "10.8.4.1"
FW_WAN, EXT = "198.51.100.1", "198.51.100.9"
PORT = 8080

# The firewall fw's owner wrote, for a router: nothing is forwarded except
# from the LAN to the outside, and the answers.
RULES = """
table ip filter {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        iifname "br0" oifname "wan" accept
    }
}
"""


def build(net):
    # Bridged frames are shown to the IP hooks only when this module is
    # loaded. A container runtime usually loads it; here the lab does. It is
    # the one thing this lab changes outside its namespaces, and it stays
    # loaded after `netlab down` (harmless: `modprobe -r br_netfilter`).
    if not sh(["modprobe", "br_netfilter"]).ok:
        raise LabError("cannot load the br_netfilter kernel module")
    fw = net.router("fw")
    net.lan("fw", {"h1": f"{H1}/24", "h2": f"{H2}/24", "cam": f"{CAM}/24"})
    fw.must(f"ip addr add {FW_LAN}/24 dev br0")
    ext = net.node("ext")
    net.link(fw, ext, a_if="wan", a_ip=f"{FW_WAN}/24", b_ip=f"{EXT}/24")
    for h in ("h1", "h2", "cam"):
        net[h].must(f"ip route add default via {FW_LAN}")
    ext.must(f"ip route add default via {FW_WAN}")
    fw.sysctl("net.bridge.bridge-nf-call-iptables", 1)
    fw.must(["nft", "-f", "-"], input=RULES)
    for h in ("h1", "h2", "cam", "ext"):
        start_service(net[h], "web", greet=h, bind="0.0.0.0", port=PORT, backlog=64, mode="echo")


def show(net):
    print("  fw is switch and router in one box:")
    print(f"    br0 {FW_LAN}/24 with ports p1 (h1 {H1}), p2 (h2 {H2}), p3 (cam {CAM})")
    print(f"    wan {FW_WAN}/24 to ext {EXT}")
    print(f"  every host runs a TCP service on port {PORT}")
    print(f"  probe:  netlab sh h1 python3 {HERE / 'probe.py'} tcp {H2} {PORT}")


def checks(net, c):
    h1, h2, cam, ext, fw = (net[n] for n in ("h1", "h2", "cam", "ext", "fw"))
    is_open = lambda node, ip: tcp_probe(node, ip, PORT)[0] == "open"

    c.section("Hosts on the same switch can talk")
    c.expect("h1 can ping h2", lambda: ping(h1, H2),
             "the frames never leave the bridge, so no route is involved. What else looks at them?\n"
             "netlab sh fw nft list ruleset;  sysctl net.bridge  on fw")
    c.expect(f"h2 can connect to h1's port {PORT}", lambda: is_open(h2, H1))

    c.section("The router's policy still holds")
    c.expect("h1 reaches ext", lambda: is_open(h1, EXT) and ping(h1, EXT))
    c.expect("ext cannot reach h1 or h2", lambda: not is_open(ext, H1) and not ping(ext, H2),
             "do not solve this lab by opening the forward chain to everything")

    c.section("The camera is reachable but may not start conversations on the LAN")
    c.expect("h1 can ping cam and connect to it", lambda: ping(h1, CAM) and is_open(h1, CAM))
    c.expect("cam cannot ping h1 or connect to h2",
             lambda: not ping(cam, H1) and not is_open(cam, H2),
             "cam and h1 are on the same switch: this is filtering between two bridge ports,\n"
             "and it has to tell a new conversation from the answer to one")
    c.expect("cam still reaches the outside", lambda: is_open(cam, EXT))

    c.section("Understanding")
    c.ask("Which kernel module passes bridged frames to the IP hooks?",
          ["br_netfilter", "br-netfilter", "br_netfilter.ko"])
    c.ask("Which sysctl switches that off for IPv4 (full name)?",
          ["net.bridge.bridge-nf-call-iptables", "net.bridge.bridge_nf_call_iptables",
           "net/bridge/bridge-nf-call-iptables"])
    c.ask("In fw's forward chain, which input interface name does a frame bridged "
          "from h1 to h2 carry: the port's or the bridge's (port/bridge)?", "bridge")
    c.ask("Was ARP between h1 and h2 affected by the fault (yes/no)?", "no")
    c.ask("Which nftables address family filters frames inside the bridge itself, "
          "without that module?", "bridge")
    c.ask("Without the module, does a rule in `table ip filter` see a frame bridged "
          "from h1 to h2 (yes/no)?", "no")
    c.ask("Does a packet routed from h1 to ext pass the ip forward hook when the "
          "module is not loaded (yes/no)?", "yes")
