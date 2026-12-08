import json
import random
import struct
import sys
import time

from netlab import lldp
from netlab.checks import HERE, capture, inject, running, wait_for
from netlab.core import STATE_DIR

TITLE = "LLDP: what the neighbour on the cable says about itself"
REQUIRES = ["ip", "gcc", "make"]

LLDP = HERE / "lldp.py"
GROUP = "01:80:c2:00:00:0e"


def build(net):
    tag = lambda: f"{random.randrange(0x10000):04x}"
    ver = lambda: f"{random.randrange(2, 9)}.{random.randrange(10)}.{random.randrange(1, 40)}"
    h1, sw1, peer = net.node("h1"), net.node("sw1"), net.node("peer")
    net.link(h1, sw1, a_if="eth0", b_if="p1")
    for name, port in (("cam", "p2"), ("ap", "p3")):
        net.link(net.node(name), sw1, a_if="eth0", b_if=port)
    net.bridge(sw1, "br0", ["p1", "p2", "p3"])
    net.link(h1, peer, a_if="eth1", b_if="eth0")

    d = net.data
    d["sw"] = {
        "interval": 1, "chassis": ["mac", sw1.mac("br0")],
        "port": ["ifname", f"ge-0/0/{random.randrange(1, 48)}"], "ttl": 120,
        "port_description": f"access port, room {random.randrange(100, 400)}",
        "name": f"sw-floor{random.randrange(1, 9)}-{tag()}",
        "description": f"ExampleOS {ver()} (build {random.randrange(1000, 9999)}) on EX-{random.choice([2300, 3400, 4600])}",
        "capabilities": [["bridge", "router"], ["bridge", "router"]],
        "management": f"10.14.3.{random.randrange(2, 250)}", "vlan": random.randrange(10, 400)}
    d["cam"] = {"interval": 1, "chassis": ["mac", net["cam"].mac("eth0")], "port": ["mac", net["cam"].mac("eth0")],
                "ttl": 120, "name": f"ipcam-{tag()}", "description": f"IPC firmware {ver()}",
                "capabilities": [["station"], ["station"]], "management": f"10.14.3.{random.randrange(2, 250)}"}
    d["ap"] = {"interval": 1, "chassis": ["mac", net["ap"].mac("eth0")], "port": ["ifname", "eth0"],
               "ttl": 120, "name": f"ap-{tag()}", "description": f"AP firmware {ver()}",
               "capabilities": [["bridge", "wlan"], ["bridge", "wlan"]]}
    d["version"] = d["sw"]["description"].split()[1]
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    for node, iface, key in (("sw1", "p1", "sw"), ("cam", "eth0", "cam"), ("ap", "eth0", "ap")):
        path = STATE_DIR / f"{node}-lldp.json"
        path.write_text(json.dumps(d[key]))
        net[node].spawn([sys.executable, LLDP, "send", iface, path], name="lldp")
    time.sleep(0.3)


def show(net):
    print("  h1 eth0 -- p1 of sw1, a switch (bridge br0) with a camera on p2 and an access point on p3")
    print("  h1 eth1 -- peer, a machine the checks use to send h1 frames of their own")
    print("  no addresses anywhere: this lab is below IP")


def neighbours(output):
    """minilldp's output as a list of {key: rest of line}, one per neighbour."""
    table = {}
    for line in output.splitlines():
        words = line.split(None, 2)
        if len(words) >= 2 and words[0].startswith("[") and words[0].endswith("]"):
            table.setdefault(words[0], {})[words[1]] = words[2] if len(words) == 3 else ""
    return list(table.values())


def checks(net, c):
    binary = c.build("minilldp")
    if not binary:
        return
    h1, sw1, peer = net["h1"], net["sw1"], net["peer"]
    d = net.data
    mac = h1.mac("eth0")
    myname = f"h1-{random.randrange(0x1000):03x}"
    res = {}

    def listen(iface, seconds, script=None):
        """Run minilldp for `seconds`; `script(p)` runs meanwhile. Sets res."""
        with running(h1, [binary, iface, myname, seconds], startup=0.4) as p:
            res["maddr"] = h1.run(f"ip maddr show dev {iface}").out
            if script:
                script()
            wait_for(lambda: p.poll() is not None, timeout=seconds + 4, interval=0.1)
            res["rc"] = p.poll()
        res["out"] = p.output

    c.section("What you announce")
    frames = capture(sw1, "p1", during=lambda: listen("eth0", 3))
    mine = [f for f in frames if f.ethertype == lldp.ETHERTYPE and f.src == mac and f.pkttype != "outgoing"]
    tlvs = [lldp.parse(f.payload) for f in mine]
    first = tlvs[0] if tlvs and tlvs[0] else []
    kinds = [k for k, _ in first]
    c.expect("minilldp runs for its 3 seconds and exits 0", res["rc"] == 0,
             f"exit status {res['rc']} (None: still running after 7 s)\n{res['out'][-400:]}")
    c.expect(f"the switch receives LLDP frames from h1: EtherType 0x88cc, destination {GROUP}",
             bool(mine) and all(f.dst == GROUP for f in mine),
             f"frames from h1 seen on sw1 p1: {[f for f in frames if f.src == mac] or 'none'}")
    c.expect("an LLDPDU starts with chassis ID, port ID and TTL, in that order, and ends with the End TLV",
             kinds[:3] == [1, 2, 3] and kinds[-1:] == [0] and first[-1][1] == b"",
             f"TLV types in the first frame: {kinds or 'not a well-formed sequence of TLVs'}\n"
             f"payload: {mine[0].payload.hex() if mine else 'none'}")
    val = dict(first)
    c.expect("chassis ID: subtype 4 and h1's MAC; port ID: subtype 5 and `eth0`; TTL 4; "
             f"system name `{myname}`",
             val.get(1) == b"\x04" + lldp.mac_bytes(mac) and val.get(2) == b"\x05eth0"
             and val.get(3) == b"\x00\x04" and val.get(5) == myname.encode(),
             f"chassis {val.get(1, b'').hex()} port {val.get(2, b'')!r} ttl {val.get(3, b'').hex()} "
             f"name {val.get(5)!r}")
    alive = [t for t in tlvs if t and dict(t).get(3) not in (None, b"\x00\x00")]
    c.expect("one announcement at the start and one every second",
             len(alive) in (3, 4) and mine[0].t < 1.2,
             f"{len(alive)} announcements in 3 seconds, the first {mine[0].t if mine else '?'} s "
             "after the capture began")
    last = dict(tlvs[-1]) if tlvs and tlvs[-1] else {}
    c.expect("the last frame is a shutdown LLDPDU: chassis ID, port ID, a TTL of 0, End, and nothing else",
             last.get(3) == b"\x00\x00" and last.get(1) == val.get(1) and last.get(2) == val.get(2)
             and [k for k, _ in tlvs[-1]] == [1, 2, 3, 0],
             f"last frame: {tlvs[-1] if tlvs else 'none'}")
    c.expect(f"while it runs, {GROUP} is in eth0's multicast filter (ip maddr)",
             GROUP in res["maddr"], res["maddr"])

    c.section("The neighbour on eth0")
    seen = neighbours(res["out"])
    sw = d["sw"]
    want = {"chassis": f"mac {sw['chassis'][1]}", "port": f"ifname {sw['port'][1]}", "ttl": "120",
            "portdesc": sw["port_description"], "name": sw["name"], "description": sw["description"],
            "capabilities": "bridge router", "management": sw["management"], "vlan": str(sw["vlan"])}
    c.expect("minilldp lists the switch with everything it announces", want in seen,
             "printed:\n" + res["out"][-1500:] + "\nexpected one neighbour with:\n"
             + "\n".join(f"  {k} {v}" for k, v in want.items()))
    c.expect("and nobody else: the camera and the access point are behind the switch",
             len(seen) == 1, f"{len(seen)} neighbours listed")

    c.section("Frames from a neighbour you cannot trust")
    pmac = peer.mac("eth0")
    station = lambda ident, **kw: {"chassis": ["local", ident], "port": ["ifname", "eth0"], "ttl": 120, **kw}
    good = lldp.lldpdu(station("plain", name="plain-host", port_description="desk 4",
                               description="a well-behaved station",
                               capabilities=[["station", "router"], ["station"]],
                               management="10.14.3.77", vlan=77), end=False)
    good += lldp.tlv(9, b"a type from the reserved range") + lldp.tlv(127, bytes.fromhex("00120f01") + b"\x03\x6c\x03\x00\x10")
    good += lldp.tlv(127, b"\xaa\xbb\xcc\x05vendor data") + lldp.tlv(lldp.END)
    head = lambda name: lldp.tlv(1, b"\x07" + name.encode()) + lldp.tlv(2, b"\x05eth0")
    ttl = lldp.tlv(3, b"\x00\x78")
    bad = {
        "a TLV that says 200 bytes with 5 left": head("bad-1") + ttl + struct.pack("!H", 5 << 9 | 200) + b"short",
        "no TTL TLV": head("bad-2") + lldp.tlv(5, b"bad-2") + lldp.tlv(0),
        "port ID before chassis ID": lldp.tlv(2, b"\x05eth0") + lldp.tlv(1, b"\x07bad-3") + ttl + lldp.tlv(0),
        "a chassis ID that is a subtype and nothing else": lldp.tlv(1, b"\x07") + lldp.tlv(2, b"\x05eth0") + ttl + lldp.tlv(0),
        "a second chassis ID further on": head("bad-5") + ttl + lldp.tlv(1, b"\x07other") + lldp.tlv(0),
        "a TTL of one byte": head("bad-6") + lldp.tlv(3, b"\x78") + lldp.tlv(0),
        "half a TLV header at the end": head("bad-7") + ttl + b"\x0a",
        "nothing but an End TLV": lldp.tlv(0),
    }
    no_end = lldp.lldpdu(station("no-end", name="no-end-host"), end=False)
    padded = lldp.lldpdu(station("padded", name="padded-host")) + bytes(20)
    v6 = lldp.lldpdu(station("v6", name="v6-host"), end=False)
    v6 += lldp.tlv(8, b"\x11\x02" + bytes.fromhex("fe80" + "00" * 13 + "01") + b"\x02\x00\x00\x00\x01\x00") + lldp.tlv(0)
    f = lambda payload: lldp.frame(pmac, payload)

    def script():
        time.sleep(0.3)
        inject(peer, "eth0", f(good), *(f(b) for b in bad.values()), f(no_end), f(padded), f(v6),
               f(lldp.lldpdu(station("leaving", name="leaving-host"))),
               f(lldp.lldpdu(station("brief", name="brief-host", ttl=1))),
               f(lldp.lldpdu(station("renamed", name="old-name"))))
        time.sleep(0.7)
        inject(peer, "eth0", f(lldp.lldpdu(station("leaving", ttl=0))),
               f(lldp.lldpdu(station("renamed", name="new-name"))))

    listen("eth1", 4, script)
    seen = {n.get("chassis", "?"): n for n in neighbours(res["out"])}
    c.expect("minilldp survives all of it and exits 0", res["rc"] == 0,
             f"exit status {res['rc']} (negative: killed by a signal)\n{res['out'][-300:]}")
    want = {"chassis": "local plain", "port": "ifname eth0", "ttl": "120", "portdesc": "desk 4",
            "name": "plain-host", "description": "a well-behaved station", "capabilities": "station",
            "management": "10.14.3.77", "vlan": "77"}
    c.expect("a station with TLVs you do not know among the ones you do: listed, the unknown ones skipped",
             seen.get("local plain") == want,
             f"printed for it: {seen.get('local plain')}\nexpected: {want}\n"
             "capabilities are the enabled ones (the second 16 bits)")
    extra = {4: ["local"], 5: ["local other"]}      # what a lenient parser would list them as
    for i, what in enumerate(bad, 1):
        names = [f"local bad-{i}"] + extra.get(i, [])
        c.expect(f"discarded: {what}", res["rc"] == 0 and not any(n in seen for n in names),
                 f"neighbours listed: {sorted(seen)}")
    c.expect("accepted: an LLDPDU that ends without an End TLV, and one with padding after it",
             "local no-end" in seen and "local padded" in seen, f"neighbours listed: {sorted(seen)}")
    c.expect("a management address that is not IPv4: the station is listed, without a management line",
             "local v6" in seen and "management" not in seen["local v6"], f"{seen.get('local v6')}")
    c.expect("a station that sent a shutdown LLDPDU (TTL 0) is gone", "local leaving" not in seen,
             f"neighbours listed: {sorted(seen)}")
    c.expect("a station whose TTL of 1 second ran out is gone", "local brief" not in seen,
             f"neighbours listed: {sorted(seen)}")
    c.expect("a station that announced itself twice is listed once, with what it said last",
             seen.get("local renamed", {}).get("name") == "new-name"
             and sum(k == "local renamed" for k in (n.get("chassis") for n in neighbours(res["out"]))) == 1,
             f"{seen.get('local renamed')}")
    c.expect("so the table is: plain, no-end, padded, v6, renamed",
             sorted(seen) == sorted(f"local {n}" for n in ("plain", "no-end", "padded", "v6", "renamed")),
             f"neighbours listed: {sorted(seen)}")

    c.section("What the network tells anyone who listens")
    c.ask("Which software version does the switch run, according to its system description?", d["version"])
    c.ask("Which address would you try first to reach the switch's management interface?",
          sw["management"], kind="ip")
    c.ask("How many bits of a TLV header are the length?", 9, kind="int")
    c.ask("Does a Linux bridge forward a frame sent to 01:80:c2:00:00:0e (yes/no)?", "no")
    c.ask("On sw1: `ip link set br0 type bridge group_fwd_mask 0x4000`. Run minilldp on eth0 "
          "again. What is the camera's system name?", d["cam"]["name"])
    c.ask("And the software version of the access point?", d["ap"]["description"].split()[-1])
