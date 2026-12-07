import random
import sys
import time

from netlab.checks import HERE, capture, udp, wait_for

TITLE = "IGMP snooping and the bridge multicast table"
REQUIRES = ["ip", "bridge", "tcpdump"]

HOSTS = ["src", "rx1", "rx2", "idle", "mon", "legacy"]      # on ports p1 to p6
MCAST = HERE / "mcast.py"


def build(net):
    sw, _ = net.lan("sw1", {h: f"10.7.3.{i + 1}/24" for i, h in enumerate(HOSTS)})
    a, b, c = (random.randrange(1, 255) for _ in range(3))
    group, other = f"239.{a}.{b}.{c}", f"239.{a ^ 0x55}.{b}.{c}"
    port = random.randrange(20000, 60000)
    net.data.update(group=group, other=other, port=port)

    # The switch as its owner configured it: multicast with no known receiver
    # is not flooded to every port. IGMP snooping is on (the bridge default),
    # and nothing on this LAN sends IGMP queries.
    for i in range(1, len(HOSTS) + 1):
        sw.must(f"ip link set dev p{i} type bridge_slave mcast_flood off")

    net["src"].spawn([sys.executable, MCAST, "send", "eth0", group, port, 1, 0, "frame", 0.1],
                     name="stream")
    for h in ("rx1", "rx2"):
        net[h].spawn([sys.executable, MCAST, "recv", "eth0", group, port], name="recv")
    time.sleep(0.5)


def show(net):
    print(f"  src sends a datagram to {net.data['group']} port {net.data['port']} ten times a second")
    print("  rx1 and rx2 have joined the group; what they receive: /run/netlab/rx1-recv.log")
    print("  switch ports: " + "  ".join(f"p{i + 1}={h}" for i, h in enumerate(HOSTS)))
    print(f"  to send to another group:  netlab sh src python3 {MCAST} send eth0 GROUP PORT")


def arriving(net, host, group, seconds=1.0, send=None):
    """How many datagrams for `group` reach `host` in `seconds` (or while send() runs)."""
    frames = capture(net[host], "eth0", during=send or (lambda: time.sleep(seconds)))
    return sum(1 for f in frames if f.pkttype != "outgoing" and (u := udp(f)) and u.ip.dst == group)


def checks(net, c):
    group, other, port = net.data["group"], net.data["other"], net.data["port"]

    def burst():
        net["src"].run([sys.executable, MCAST, "send", "eth0", other, port, 1, 5, "other", 0.05])

    def got_other(host):
        return arriving(net, host, other, send=burst)

    c.section(f"The stream ({group}) reaches the hosts that joined it")
    # After a querier appears the bridge waits one query response interval
    # (10 s) before it trusts its table, so give it time.
    ok = wait_for(lambda: arriving(net, "rx1", group, 0.6) > 0, timeout=25, interval=0.5)
    c.expect("rx1 receives the stream", ok,
             "rx1 has joined (ip maddr) and the switch knows it (bridge mdb show), "
             "yet the switch does not use what it knows. What is missing on this LAN?")
    c.expect("rx2 receives the stream", lambda: arriving(net, "rx2", group) > 0)
    c.expect("idle, which did not join, receives none of it",
             lambda: arriving(net, "idle", group) == 0,
             "flooding multicast to every port is the thing snooping is there to avoid")
    c.expect(f"rx1 is not sent a group it did not join ({other})",
             lambda: got_other("rx1") == 0,
             "turning flooding back on for a port is not the fix")

    c.section("mon: a port that wants every group")
    c.expect("mon receives the stream", lambda: arriving(net, "mon", group) > 0)
    c.expect(f"mon also receives {other}, which nobody has joined",
             lambda: got_other("mon") > 0,
             "a port where a multicast router (or a recorder) sits gets all groups: mcast_router")

    c.section("legacy: a device that never sends IGMP")
    c.expect("legacy receives the stream", lambda: arriving(net, "legacy", group) > 0,
             "the switch cannot learn this membership, so tell it: bridge mdb add")
    c.expect(f"legacy is sent only that group, not {other}",
             lambda: got_other("legacy") == 0)
    c.expect("idle still receives neither group",
             lambda: arriving(net, "idle", group) == 0 and got_other("idle") == 0)

    c.section("Understanding")
    c.ask("Before your change, did `bridge mdb show` already list rx1's port for the "
          "group (yes/no)?", "yes")
    c.ask("About how many seconds passed between enabling the querier and rx1 "
          "receiving the stream?", [9, 10, 11, 12], kind="int")
    c.ask("Which source IP address do the switch's IGMP queries carry?", "0.0.0.0", kind="ip")
    c.ask("To which address is a general query sent?", "224.0.0.1", kind="ip")
    c.ask("rx1 announced its membership with IGMP version 3. Which version are its "
          "answers to the switch's queries?", 2, kind="int")
    c.ask("How is an entry the switch learned from a report marked in `bridge mdb show` "
          "(temp/permanent)?", "temp")
    c.ask("After how many seconds does such an entry expire if no report refreshes it?",
          260, kind="int")
    c.ask("Does ARP still work through a port with mcast_flood off (yes/no)?", "yes")
    c.ask("With your configuration in place, does a datagram from src to 224.0.0.251 "
          "(mDNS) reach idle (yes/no)? Try it.", "no")
