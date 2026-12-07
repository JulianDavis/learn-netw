import json
import random
import struct
import sys
import time

from netlab.checks import HERE, capture, udp
from netlab.core import STATE_DIR

TITLE = "Service discovery: mDNS and SSDP"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

H1 = "10.7.5.10"
DISCO = HERE / "disco.py"
MDNS_GROUP, MDNS_PORT, MDNS_MAC = "224.0.0.251", 5353, "01:00:5e:00:00:fb"
TYPES = {"A": 1, "PTR": 12, "TXT": 16, "SRV": 33}
ENUM = "_services._dns-sd._udp.local"


def build(net):
    rnd = lambda: f"{random.randrange(0x10000):04x}"
    ver = lambda: f"{random.randrange(1, 6)}.{random.randrange(10)}.{random.randrange(1, 30)}"
    octets = random.sample(range(20, 250), 6)
    devs = {}       # node -> {"ip", "host", "services": {type: port}, "txt": [...]}
    for node, kind, services, txt in (
            ("gw", "gw", {"_http._tcp": 80},
             [f"model=RT-{random.randrange(100, 999)}", f"fw={ver()}"]),
            ("cam", "cam", {"_http._tcp": 80, "_rtsp._tcp": 554},
             [f"model=IPC-{random.randrange(100, 999)}", f"fw={ver()}", f"serial={rnd()}{rnd()}"]),
            ("printer", "prn", {"_http._tcp": 80, "_ipp._tcp": 631},
             [f"ty=LaserPrint-{random.randrange(1000, 9999)}", "rp=ipp/print",
              f"note=floor-{random.randrange(1, 9)}"]),
            ("nas", "nas", {"_http._tcp": random.randrange(5000, 5100), "_smb._tcp": 445},
             [f"model=DS-{random.randrange(100, 999)}", f"fw={ver()}"])):
        devs[node] = {"host": f"{kind}-{rnd()}", "services": services, "txt": txt}
    devs["gw"]["ip"] = "10.7.5.1"
    for node, o in zip(("cam", "printer", "nas"), octets):
        devs[node]["ip"] = f"10.7.5.{o}"
    tv_ip, phone_ip, rogue_ip = (f"10.7.5.{o}" for o in octets[3:])
    tv = {"ip": tv_ip, "kernel": f"3.10.{random.randrange(20, 110)}",
          "port": random.randrange(49152, 65000), "fw": ver()}
    net.data.update(devices=devs, tv=tv)

    net.router("gw")
    net.lan("sw1", {"h1": f"{H1}/24", "gw": "10.7.5.1/24",
                    **{n: f"{devs[n]['ip']}/24" for n in ("cam", "printer", "nas")},
                    "tv": f"{tv_ip}/24", "phone": f"{phone_ip}/24", "rogue": f"{rogue_ip}/24"})
    net.autoroute()

    STATE_DIR.mkdir(parents=True, exist_ok=True)

    def start(node, role, conf):
        path = STATE_DIR / f"{node}-{role}.json"
        path.write_text(json.dumps(conf))
        net[node].spawn([sys.executable, DISCO, role, "eth0", path], name=role)

    for node, d in devs.items():
        host = f"{d['host']}.local"
        records = [[host, "A", d["ip"]]]
        for stype, port in d["services"].items():
            inst = f"{d['host']}.{stype}.local"
            records += [[f"{stype}.local", "PTR", inst], [ENUM, "PTR", f"{stype}.local"],
                        [inst, "SRV", port, host], [inst, "TXT", d["txt"]]]
        if node == "gw":
            records.append(["trap.local", "A", d["ip"]])
        start(node, "mdns", {"records": records})
    start("rogue", "mdns", {"malformed": ["trap.local"]})
    start("tv", "ssdp-device", {
        "server": f"Linux/{tv['kernel']} UPnP/1.0 SmartTV/{tv['fw']}",
        "location": f"http://{tv_ip}:{tv['port']}/description.xml",
        "usn": f"uuid:{rnd()}{rnd()}-{rnd()}-{rnd()}-{rnd()}-{rnd()}{rnd()}{rnd()}",
        "st": "upnp:rootdevice"})
    net["phone"].spawn([sys.executable, DISCO, "ssdp-search", "eth0", 3], name="ssdp-search")
    time.sleep(0.5)


def show(net):
    print("  a home LAN, 10.7.5.0/24: h1 (you, 10.7.5.10), a gateway, a camera, a printer,")
    print("  a NAS, a TV, a phone and one device that is not what it seems")
    print("  none of their names or addresses are given: finding them is the lab")


def question(payload):
    """(name, qtype, qclass) of the first question of a DNS query, or None."""
    try:
        ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", payload)
        if flags & 0x8000 or qd != 1 or an or ns or ar:
            return None
        off, labels = 12, []
        while payload[off]:
            n = payload[off]
            if n > 63:
                return None
            labels.append(payload[off + 1:off + 1 + n].decode())
            off += 1 + n
        qtype, qclass = struct.unpack_from("!HH", payload, off + 1)
        if off + 5 != len(payload):
            return None
        return ".".join(labels), qtype, qclass
    except (IndexError, struct.error, UnicodeDecodeError):
        return None


def checks(net, c):
    binary = c.build("mdnsq")
    if not binary:
        return
    h1, cam_node = net["h1"], net["cam"]
    devs, tv = net.data["devices"], net.data["tv"]
    cam, nas, gw = devs["cam"], devs["nas"], devs["gw"]

    def ask(name, qtype, sniff=False):
        """Run mdnsq on h1. Returns (result, sorted output lines, seconds, queries seen at cam)."""
        res = {}

        def go():
            t0 = time.monotonic()
            res["r"] = h1.run([binary, name, qtype], timeout=10)
            res["took"] = time.monotonic() - t0
        frames = capture(cam_node, "eth0", during=go) if sniff else go() or []
        seen = [u for u in map(udp, frames)
                if u and u.ip.frame.pkttype != "outgoing" and u.dport == MDNS_PORT and u.ip.src == H1]
        lines = sorted(l.strip() for l in res["r"].out.splitlines() if l.strip())
        return res["r"], lines, res["took"], seen

    def expect_lines(desc, name, qtype, want, hint=""):
        r, lines, took, _ = ask(name, qtype)
        c.expect(desc, r.ok and lines == sorted(want),
                 f"mdnsq {name} {qtype}: exit status {r.rc}, printed:\n" + "\n".join(lines) +
                 f"\n{r.err.strip()[-200:]}\nexpected:\n" + "\n".join(sorted(want)) + hint)

    c.section("An address record")
    host = f"{cam['host']}.local"
    r, lines, took, seen = ask(host, "A", sniff=True)
    c.expect(f"`mdnsq {host} A` prints the camera's address and exits 0",
             r.ok and lines == [f"{host} A {cam['ip']}"],
             f"exit status {r.rc}, printed:\n{r.out}{r.err.strip()[-200:]}")
    c.expect("it collects answers for the whole second", 0.9 <= took < 3, f"it ran for {took:.2f}s")
    q = question(seen[0].data) if seen else None
    c.expect(f"one query on the wire, to {MDNS_GROUP} port {MDNS_PORT}, Ethernet destination "
             f"{MDNS_MAC}, from a port other than {MDNS_PORT}",
             len(seen) == 1 and seen[0].ip.dst == MDNS_GROUP and seen[0].ip.frame.dst == MDNS_MAC
             and seen[0].sport != MDNS_PORT,
             f"the camera saw: {[(u.ip.frame.dst, u) for u in seen] or 'nothing'}")
    c.expect("it is a well-formed DNS query: one question, the name as length-prefixed "
             "labels, type A, class IN, nothing after it",
             bool(q) and q[0].lower() == host and q[1] == 1 and q[2] & 0x7FFF == 1,
             f"payload: {seen[0].data.hex() if seen else 'none'}\ndecoded question: {q}")

    c.section("Browsing for services")
    http = [f"_http._tcp.local PTR {d['host']}._http._tcp.local" for d in devs.values()]
    expect_lines("`mdnsq _http._tcp.local PTR` lists the four web interfaces on the LAN",
                 "_http._tcp.local", "PTR", http,
                 "\nthe instance names in these answers are compressed: follow the pointers")
    types = [f"{ENUM} PTR {stype}.local" for d in devs.values() for stype in d["services"]]
    expect_lines(f"`mdnsq {ENUM} PTR` lists every service type, once per device offering it",
                 ENUM, "PTR", types)

    c.section("Resolving one service")
    inst = f"{nas['host']}._http._tcp.local"
    expect_lines("SRV: the port and host name behind the NAS's web interface",
                 inst, "SRV", [f"{inst} SRV {nas['services']['_http._tcp']} {nas['host']}.local"])
    inst = f"{cam['host']}._http._tcp.local"
    expect_lines("TXT: what the camera tells anyone who asks",
                 inst, "TXT", [f"{inst} TXT {' '.join(cam['txt'])}"])

    c.section("Answers that are not well-formed")
    r, lines, took, _ = ask("trap.local", "A")
    c.expect("`mdnsq trap.local A` returns within 3 seconds and does not crash",
             r.rc in (0, 1) and took < 3,
             f"exit status {r.rc} after {took:.1f}s (124: killed after 10 s; negative or >128: "
             "killed by a signal)\na compression pointer can point at itself")
    c.expect("it prints the one sound answer and nothing from the ten others",
             r.ok and lines == [f"trap.local A {gw['ip']}"],
             "printed:\n" + "\n".join(lines) + f"\nexpected:\ntrap.local A {gw['ip']}\n"
             "one device answers this name with ten messages:\n"
             "  a name that is a pointer to itself; two pointers at each other;\n"
             "  RDATA cut short of its RDLENGTH; half a header;\n"
             "  a good record followed by a truncated one; a label running past the end;\n"
             "  a pointer past the end; an A record of 3 bytes;\n"
             "  a count of records that are not there;\n"
             "  and a record in the additional section of a message with no answers")
    r, lines, took, _ = ask("nobody-home.local", "A")
    c.expect("a name nobody has: no output, exit status 1",
             r.rc == 1 and not lines, f"exit status {r.rc}, printed:\n{r.out}")

    c.section("What the devices give away")
    fw = next(t.split("=")[1] for t in cam["txt"] if t.startswith("fw="))
    c.ask("Which firmware version does the camera announce (the value of fw)?", fw)
    c.ask("On which TCP port does the camera offer RTSP (ask for its SRV record)?", 554, kind="int")
    c.ask("The TV speaks SSDP, not mDNS. Watch it (tcpdump -A, UDP port 1900). Which "
          "Linux kernel version does its SERVER header give away?", tv["kernel"])
    c.ask("Which TCP port does the TV's LOCATION header point to?", tv["port"], kind="int")
    c.ask("To which group address are SSDP searches sent?", "239.255.255.250", kind="ip")
    c.ask("What is the largest length a single DNS label can have?", 63, kind="int")
    c.ask("The two top bits of a length byte mark a compression pointer. Value of "
          "that byte's top two bits, in binary?", ["11", "0b11"])
    c.ask("Can a router forward a datagram sent to 224.0.0.251 to another network (yes/no)?", "no")
