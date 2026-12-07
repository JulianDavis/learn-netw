import random
import sys
import time

from netlab.checks import HERE, capture, start_service, tcp_probe, udp, wait_for

TITLE = "Break/fix: firewall and NAT faults"
REQUIRES = ["ip", "nft", "tcpdump"]

LAN = "192.168.86"
H1, WEB, GW_LAN = f"{LAN}.11", f"{LAN}.80", f"{LAN}.1"
COLLECTORS = {"log1": f"{LAN}.91", "log2": f"{LAN}.92"}
GW_WAN, EXT, SENSOR, ROGUE = "203.0.113.1", "203.0.113.50", "203.0.113.60", "203.0.113.99"
SVC, PUB, SSH = 8080, 80, 22

SENDER = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[2])))
n = 0
while True:
    n += 1
    try:
        s.sendto(b"reading %d" % n, (sys.argv[1], int(sys.argv[2])))
    except OSError:
        pass
    time.sleep(0.5)
"""


def ruleset(admin, port, collector):
    return f"""
table ip nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat;
        iifname "eth1" tcp dport {PUB} dnat to {WEB}:{SVC}
        iifname "eth1" udp dport {port} dnat to {collector}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat;
        oifname "eth1" masquerade
    }}
}}
table inet filter {{
    chain input {{
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iif "lo" accept
        icmp type echo-request accept
        iifname "eth1" tcp dport {SSH} drop
        ip saddr {admin} tcp dport {SSH} accept
        iifname "eth0" tcp dport {SSH} accept
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        iifname "eth0" oifname "eth1" accept
        iifname "eth1" ip daddr {LAN}.0/24 udp dport {port} accept
    }}
}}
"""


def build(net):
    admin = f"203.0.113.{random.randrange(70, 90)}"
    port = random.randrange(5500, 5600)
    old, new = random.sample(sorted(COLLECTORS), 2)
    net.data.update(admin=admin, port=port, old=old, new=new)

    gw = net.router("gw")
    net.lan("sw1", {"h1": f"{H1}/24", "web": f"{WEB}/24", "gw": f"{GW_LAN}/24",
                    **{n: f"{ip}/24" for n, ip in COLLECTORS.items()}})
    net.lan("sw2", {"gw": f"{GW_WAN}/24", "ext": f"{EXT}/24", "admin": f"{admin}/24",
                    "sensor": f"{SENSOR}/24", "rogue": f"{ROGUE}/24"})
    for h in ("h1", "web", *COLLECTORS):
        net[h].must(f"ip route add default via {GW_LAN}")
    # One outside host does know a route to the inside, as an attacker on the
    # provider's network would.
    net["rogue"].must(f"ip route add {LAN}.0/24 via {GW_WAN}")

    for node in ("ext", "web", "h1"):
        start_service(net[node], "web", greet=node, bind="0.0.0.0", port=SVC, backlog=64, mode="echo")
    start_service(gw, "ssh", greet="gw-ssh", bind="0.0.0.0", port=SSH, backlog=64, mode="echo")
    start_service(gw, "admin", greet="gw-admin", bind="0.0.0.0", port=SVC, backlog=64, mode="echo")
    for name in COLLECTORS:      # collectors only listen; they never answer
        net[name].spawn([sys.executable, HERE / "udpsvc.py", "device", port, name], name="collector")

    # Last week's configuration: readings went to the old collector. The
    # sensor has been sending ever since, from the same port, twice a second.
    gw.must(["nft", "-f", "-"], input=ruleset(admin, port, COLLECTORS[old]))
    net["sensor"].spawn([sys.executable, "-c", SENDER, GW_WAN, port], name="sender")
    time.sleep(1.2)
    # Today's configuration: the same, with the new collector's address.
    gw.must("nft flush ruleset")
    gw.must(["nft", "-f", "-"], input=ruleset(admin, port, COLLECTORS[new]))


def show(net):
    d = net.data
    print(f"  inside   {LAN}.0/24   h1 {H1}, web {WEB}, log1 {COLLECTORS['log1']}, "
          f"log2 {COLLECTORS['log2']}, gw {GW_LAN} (eth0)")
    print(f"  outside  203.0.113.0/24   gw {GW_WAN} (eth1), ext {EXT}, admin {d['admin']}, "
          f"sensor {SENSOR}, rogue {ROGUE}")
    print("  what gw is supposed to do:")
    print(f"    1. inside hosts reach the outside (ext runs a service on tcp/{SVC})")
    print(f"    2. {GW_WAN}:{PUB} is forwarded to web's tcp/{SVC}")
    print(f"    3. gw's own port {SSH} is open to the inside and, from outside, to admin only")
    print(f"    4. the sensor's readings (udp/{d['port']} to {GW_WAN}) go to {d['new']} "
          f"({COLLECTORS[d['new']]}); until last week they went to {d['old']}")
    print("    5. nothing else gets in")
    print("  four of these are broken. The ruleset is gw's: netlab sh gw nft list ruleset")
    print(f"  probe:      netlab sh h1 python3 {HERE / 'probe.py'} tcp {EXT} {SVC}")
    print(f"  conntrack:  netlab sh gw conntrack -L   (or: python3 {HERE / 'ct.py'} list)")


def readings(net, name, seconds=1.6):
    """Sensor datagrams arriving at collector `name` within `seconds`."""
    frames = capture(net[name], "eth0", during=lambda: time.sleep(seconds))
    return sum(1 for f in frames if f.pkttype != "outgoing" and (u := udp(f))
               and u.dport == net.data["port"] and u.data.startswith(b"reading"))


def checks(net, c):
    d = net.data
    h1, gw, ext, admin, rogue = (net[n] for n in ("h1", "gw", "ext", "admin", "rogue"))
    probe = lambda node, ip, port: tcp_probe(node, ip, port)

    c.section("1. Inside to outside")
    c.expect("h1 reaches the service on ext", lambda: probe(h1, EXT, SVC) == ("open", "hello from ext"),
             "capture on gw's eth1: does the SYN leave, does the SYN-ACK come back, and then?")

    c.section("2. The port forward")
    c.expect(f"ext connects to {GW_WAN}:{PUB} and is greeted by web",
             lambda: probe(ext, GW_WAN, PUB) == ("open", "hello from web"),
             "rewriting the destination does not by itself allow the packet through")

    c.section(f"3. Port {SSH} on gw")
    c.expect("open to h1", lambda: probe(h1, GW_LAN, SSH)[0] == "open")
    c.expect(f"open to admin ({d['admin']})", lambda: probe(admin, GW_WAN, SSH)[0] == "open",
             "the rule that allows admin is there. Is it ever reached?")
    c.expect("closed to ext", lambda: probe(ext, GW_WAN, SSH)[0] != "open")

    c.section("4. The sensor's readings")
    c.expect(f"they arrive at {d['new']}",
             lambda: wait_for(lambda: readings(net, d["new"]) > 0, timeout=4, interval=0.1),
             f"the rule names {COLLECTORS[d['new']]}, and still they go elsewhere. "
             "Rules are consulted for the first packet of a flow; this flow is a week old")
    c.expect(f"and no longer at {d['old']}", lambda: readings(net, d["old"]) == 0)

    c.section("5. Nothing else gets in")
    c.expect(f"gw's port {SVC} is closed to the outside", lambda: probe(ext, GW_WAN, SVC)[0] != "open")
    c.expect("rogue, which has a route to the inside, cannot connect to h1 or web directly",
             lambda: probe(rogue, H1, SVC)[0] != "open" and probe(rogue, WEB, SVC)[0] != "open",
             "the forward chain must still drop what nothing allows")

    c.section("Understanding")
    c.ask("Connections from h1 to ext failed. Which packet of the handshake was "
          "dropped at gw (syn / syn-ack / ack)?", ["syn-ack", "synack", "syn/ack", "syn ack"])
    c.ask("In which chain was it dropped?", "forward")
    c.ask("When a packet matches a drop rule, are the rules after it still evaluated (yes/no)?", "no")
    c.ask("The forwarded web connection arrives in the forward chain with which "
          f"destination port ({PUB} or {SVC})?", SVC, kind="int")
    c.ask("Which conntrack command deletes entries (the option letter, as in "
          "`conntrack -X`)?", ["d", "-d", "f", "-f"])
    c.ask("Without your intervention, how many seconds without a packet would it have "
          "taken for the sensor's old entry to expire (it never saw a reply)?", 30, kind="int")
    c.ask("Does `nft flush ruleset` remove conntrack entries (yes/no)?", "no")
