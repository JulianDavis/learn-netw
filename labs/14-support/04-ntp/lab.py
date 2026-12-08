import json
import random
import sys
import time

from netlab.checks import HERE, capture, ping, udp
from netlab.core import STATE_DIR

TITLE = "NTP: what time is it, and how sure are you"
REQUIRES = ["ip", "tc", "gcc", "make"]

NTPD = HERE / "ntpd.py"
H1 = "10.14.40.10"
GOOD, FAR = "10.14.41.2", "10.14.42.2"
EPOCH = 2208988800
ONE_WAY, FAR_OUT = 0.050, 0.090         # seconds of delay per direction (netem)
PROCESSING = 0.15
MODES = ("wrong-origin", "wrong-mode", "kod", "unsync", "echo", "short", "other-source", "silent")


def build(net):
    d = net.data
    octets = random.sample(range(10, 250), len(MODES))
    d.update(offset=round(random.choice([-1, 1]) * random.uniform(20, 3000), 6),
             servers={m: f"10.14.41.{o}" for m, o in zip(MODES, octets)},
             kiss=random.choice(["RATE", "DENY", "RSTR"]),
             upstream=f"10.14.99.{random.randrange(2, 250)}",
             clock=random.choice(["GPS", "PPS", "DCF", "GAL"]))
    r1 = net.router("r1")
    net.link(net.node("h1"), r1, a_ip=f"{H1}/24", b_ip="10.14.40.1/24")
    net.link(net.node("ntp"), r1, a_ip=f"{GOOD}/24", b_ip="10.14.41.1/24")
    net.link(net.node("far"), r1, a_ip=f"{FAR}/24", b_ip="10.14.42.1/24")
    net.autoroute()
    for ip in d["servers"].values():
        net["ntp"].must(f"ip addr add {ip}/24 dev eth0")
    # A path with some length to it: every packet r1 sends is held back.
    for ifname, delay in (("eth0", ONE_WAY), ("eth1", ONE_WAY), ("eth2", FAR_OUT)):
        r1.must(f"tc qdisc add dev {ifname} root netem delay {int(delay * 1000)}ms")

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / "ntp-ntpd.json"
    path.write_text(json.dumps({
        "offset": d["offset"], "processing": PROCESSING,
        "servers": [{"bind": GOOD, "mode": "good", "stratum": 2, "refid": d["upstream"]}]
        + [{"bind": ip, "mode": m, "stratum": 2, "refid": d["upstream"], "kiss": d["kiss"]}
           for m, ip in d["servers"].items()]}))
    net["ntp"].spawn([sys.executable, NTPD, "serve", path], name="ntpd")
    path = STATE_DIR / "far-ntpd.json"
    path.write_text(json.dumps({"offset": d["offset"], "processing": PROCESSING, "servers": [
        {"bind": FAR, "mode": "good", "stratum": 1, "refid": d["clock"]}]}))
    net["far"].spawn([sys.executable, NTPD, "serve", path], name="ntpd")
    time.sleep(0.4)


def show(net):
    s = net.data["servers"]
    print(f"  h1 (you, {H1}) -- r1 -- ntp ({GOOD}), a time server; r1 -- far ({FAR}), another")
    print("  r1 holds every packet back for a while: the servers are some distance away")
    print("  the servers' clock is not your machine's clock; the question is by how much")
    print("  ntp has more addresses, each with a server that gets something wrong:")
    for mode in MODES:
        print(f"    {s[mode]:<14} {mode}")


def checks(net, c):
    binary = c.build("sntp")
    if not binary:
        return
    h1 = net["h1"]
    d = net.data
    s, off = d["servers"], d["offset"]
    # Resolve the neighbours first: a datagram that has to wait for ARP on a
    # slow path is delayed in one direction only, which skews the measurement.
    for ip in [GOOD, FAR, *s.values()]:
        ping(h1, ip, wait=2)

    def run(server, sniff=None):
        res = {}

        def go():
            t0 = time.monotonic()
            res["r"] = h1.run([binary, server], timeout=10)
            res["took"] = time.monotonic() - t0
        frames = capture(*sniff, during=go) if sniff else go() or []
        r = res["r"]
        fields = dict(l.split(None, 1) for l in r.out.splitlines() if len(l.split(None, 1)) == 2)
        return r, fields, res["took"], frames

    def number(fields, key):
        try:
            return float(fields[key])
        except (KeyError, ValueError):
            return None

    c.section("The request")
    before = time.time()
    r, fields, took, frames = run(GOOD, sniff=(net["ntp"], "eth0"))
    reqs = [u for u in map(udp, frames) if u and u.ip.src == H1 and u.dport == 123]
    data = reqs[0].data if reqs else b""
    c.expect("one datagram to UDP port 123, 48 bytes long", len(reqs) == 1 and len(data) == 48,
             f"seen from h1: {reqs or 'nothing'}")
    c.expect("its first byte is 0x23: leap indicator 0, version 4, mode 3 (client)",
             data[:1] == b"\x23", f"first byte: {data[:1].hex() or 'none'}")
    t1 = int.from_bytes(data[40:48], "big") / 2**32 - EPOCH if len(data) == 48 else 0
    c.expect("the transmit timestamp is the time of sending: seconds since 1900 and a 32-bit fraction",
             before - 0.05 <= t1 <= before + 1.0,
             f"transmit timestamp {data[40:48].hex()} is {t1 - before:+.3f} s from the moment "
             "sntp was started (expected 0 to 1 s after it)")

    c.section("Offset and delay")
    c.expect(f"`sntp {GOOD}` exits 0 and prints stratum 2 and the reference ID {d['upstream']}",
             r.ok and fields.get("stratum") == "2" and fields.get("refid") == d["upstream"],
             f"exit status {r.rc}, printed:\n{r.out}{r.err.strip()[-200:]}")
    runs = [(number(fields, "offset"), number(fields, "delay"))]
    for _ in range(2):
        _, f2, _, _ = run(GOOD)
        runs.append((number(f2, "offset"), number(f2, "delay")))
    c.expect(f"three runs, and each time the offset is the servers' {off:+.3f} s, within 20 ms",
             all(o is not None and abs(o - off) < 0.020 for o, _ in runs),
             f"offsets printed: {[o for o, _ in runs]}")
    want = 2 * ONE_WAY
    c.expect(f"the delay is the {want * 1000:.0f} ms the packets spend on the network; the "
             f"{PROCESSING * 1000:.0f} ms the server took to answer are not in it",
             all(dl is not None and want - 0.02 < dl < want + 0.04 for _, dl in runs),
             f"delays printed: {[dl for _, dl in runs]}")
    r, fields, took, _ = run(FAR)
    o, dl = number(fields, "offset"), number(fields, "delay")
    skew = (FAR_OUT - ONE_WAY) / 2
    c.expect(f"`sntp {FAR}`: a stratum 1 server, reference ID {d['clock']}",
             r.ok and fields.get("stratum") == "1" and fields.get("refid") == d["clock"],
             f"exit status {r.rc}, printed:\n{r.out}{r.err.strip()[-200:]}")
    c.expect("the way there is longer than the way back, and the offset comes out wrong by "
             "half the difference",
             o is not None and dl is not None and abs(o - off - skew) < 0.015
             and abs(dl - FAR_OUT - ONE_WAY) < 0.04,
             f"offset {o}, expected about {off + skew:+.3f}; delay {dl}, expected about "
             f"{FAR_OUT + ONE_WAY:.3f}")

    c.section("Answers that must not be believed")
    for mode, what in (("wrong-origin", "an answer whose origin timestamp is not your transmit timestamp"),
                       ("echo", "your own request, sent back (mode 3)"),
                       ("wrong-mode", "an answer in mode 5 (broadcast), not mode 4 (server)"),
                       ("short", "the first 40 bytes of an answer"),
                       ("unsync", "a server that says its clock is not synchronised (leap indicator 3)"),
                       ("other-source", "an answer that comes from another address than the one asked"),
                       ("silent", "no answer at all")):
        r, fields, took, _ = run(s[mode])
        c.expect(f"{what}: no offset, exit status 1 within 4 seconds",
                 r.rc == 1 and "offset" not in fields and took < 4,
                 f"`sntp {s[mode]}`: exit status {r.rc} after {took:.1f}s, printed:\n{r.out}")
    r, fields, took, _ = run(s["kod"])
    c.expect(f"a kiss-o'-death (stratum 0): `kiss {d['kiss']}`, exit status 2",
             r.rc == 2 and r.out.strip() == f"kiss {d['kiss']}",
             f"`sntp {s['kod']}`: exit status {r.rc}, printed:\n{r.out}")

    c.section("What you saw")
    c.ask(f"{FAR} and {GOOD} have the same clock. By how many milliseconds do the offsets "
          "you measure against them differ?", list(range(15, 26)), kind="int")
    c.ask("How many seconds lie between the NTP epoch and the Unix epoch?", EPOCH, kind="int")
    c.ask("In which year does the 32-bit seconds field of an NTP timestamp wrap around?", 2036, kind="int")
    c.ask("How many bytes is the answer to a 48-byte request from a server that speaks "
          "plain NTP (no extensions)?", 48, kind="int")
