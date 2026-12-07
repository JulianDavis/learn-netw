import re

TITLE = "Policy routing"
REQUIRES = ["ip", "ping", "tcpdump"]

INET = "203.0.113.9"    # an address "on the internet": both ISPs answer for it
SRV = "10.5.33.10"
ISP1, ISP2 = "10.5.31.2", "10.5.32.2"
# Initial TTL of each node's replies, so the answer says who gave it.
TTL = {"isp1": 64, "isp2": 128}


def build(net):
    r1 = net.router("r1")
    net.lan("sw1", {"h1": "10.5.3.10/24", "h2": "10.5.3.20/24", "r1": "10.5.3.1/24"})   # r1 eth0
    for h in ("h1", "h2"):
        net[h].must("ip route add default via 10.5.3.1")
    for i, name in enumerate(("isp1", "isp2"), start=1):
        isp = net.node(name)
        net.link(r1, isp, a_ip=f"10.5.3{i}.1/30", b_ip=f"10.5.3{i}.2/30")              # r1 eth1, eth2
        isp.must("ip route add local 203.0.113.0/24 dev lo")
        isp.must(f"ip route add 10.5.0.0/16 via 10.5.3{i}.1")
        isp.sysctl("net.ipv4.ip_default_ttl", TTL[name])
    srv = net.node("srv")
    net.link(r1, srv, a_ip="10.5.33.1/24", b_ip=f"{SRV}/24")                           # r1 eth3
    srv.must("ip route add default via 10.5.33.1")
    r1.must(f"ip route add default via {ISP1}")


def reply_ttl(node, dst, *opts):
    out = node.run(["ping", "-n", "-c", "1", "-W", "1", *opts, dst]).out
    m = re.search(r"ttl=(\d+)", out)
    return int(m.group(1)) if m else None


def checks(net, c):
    h1, h2, r1 = net["h1"], net["h2"], net["r1"]

    c.section("By source address")
    c.expect("h1 reaches the internet through isp1",
             lambda: reply_ttl(h1, INET) == TTL["isp1"] - 1)
    c.expect("h2 reaches the internet through isp2",
             lambda: reply_ttl(h2, INET) == TTL["isp2"] - 1,
             "a rule selecting on `from 10.5.3.20`, and a table whose default is isp2")
    c.expect("h2 still reaches srv on r1's other LAN",
             lambda: reply_ttl(h2, SRV) == 63,
             "h2's packets for srv are looked up in h2's table as well: what does it say?")
    c.expect("h1 still reaches srv", lambda: reply_ttl(h1, SRV) == 63)

    c.section("By packet mark")
    c.expect("r1's own unmarked traffic leaves through isp1",
             lambda: reply_ttl(r1, INET) == TTL["isp1"])
    c.expect("r1's traffic marked 2 leaves through isp2 (ping -m 2)",
             lambda: reply_ttl(r1, INET, "-m", "2") == TTL["isp2"],
             "ip rule add fwmark 2 lookup <table>")

    c.section("The main table is untouched")

    def main_default():
        return [r.get("gateway") for r in r1.routes("table", "main") if r.get("dst") == "default"]
    c.expect("table main still has exactly one default route, via isp1",
             lambda: main_default() == [ISP1], "policy goes in rules and extra tables")

    c.section("Understanding")
    c.ask("Priority of the rule for table local, which is always consulted first?",
          0, kind="int")
    c.ask("Numeric id of table main?", 254, kind="int")
    c.ask("A rule matches a packet, but its table has no route for the destination. "
          "Does the lookup go on to the next rule (yes/no)?", "yes")
    c.ask("Which socket option puts a mark on the packets a program sends (name)?", "so_mark")
    c.ask("In the output of `ip route get 203.0.113.9 from 10.5.3.20 iif eth0` on r1, "
          "which word shows that a table other than main gave the answer?", "table")
    c.ask("Rules are evaluated in order of which field (one word)?", ["priority", "pref", "preference"])
