import random

from netlab import vpnpeer
from netlab.checks import capture, eth_frame, icmp, inject, ipv4, ping, start_service, tcp, tcp_probe

TITLE = "IPsec by hand: ip xfrm state and policy"
REQUIRES = ["ip", "tcpdump"]

RA, RB = "198.51.100.1", "203.0.113.1"
LAN_A, LAN_B = "10.12.31.0/24", "10.12.32.0/24"
H1, H2 = "10.12.31.2", "10.12.32.2"
PORT = 7012
ESP = 50


def build(net):
    net.site("ra", "h1", LAN_A, "198.51.100.0/24")
    net.site("rb", "h2", LAN_B, "203.0.113.0/24")
    spis = random.sample(range(0x1000, 0xFFFFFFFF), 4)
    net.data["spi"] = dict(zip(("tun_ab", "tun_ba", "tr_ab", "tr_ba"), spis))
    start_service(net["rb"], "mgmt", greet="rb", bind=RB, port=PORT, mode="echo")


def show(net):
    s = net.data["spi"]
    print(f"  h1 {H1} -- ra {RA} -- core -- {RB} rb -- h2 {H2}")
    print("  core knows nothing about 10.12.x.x and cannot be changed")
    print("  to build, with ESP and keys of your own choosing:")
    print(f"    tunnel mode:    {LAN_A} <-> {LAN_B} between ra and rb")
    print(f"                    SPI {s['tun_ab']:#010x} for ra > rb, {s['tun_ba']:#010x} for rb > ra")
    print(f"    transport mode: TCP between {RA} and {RB} port {PORT} (a service on rb)")
    print(f"                    SPI {s['tr_ab']:#010x} for ra > rb, {s['tr_ba']:#010x} for rb > ra")


class Esp:
    def __init__(self, ip):
        self.ip = ip
        self.spi = int.from_bytes(ip.payload[:4], "big")
        self.seq = int.from_bytes(ip.payload[4:8], "big")

    def __repr__(self):
        return f"<esp {self.ip.src} > {self.ip.dst} spi {self.spi:#x} seq {self.seq} len {self.ip.total_len}>"


def esp(frames):
    """ESP packets among what the core received (one copy of each)."""
    return [Esp(ip) for f in frames if f.pkttype != "outgoing" and (ip := ipv4(f)) and ip.proto == ESP
            and len(ip.payload) >= 8]


def checks(net, c):
    ra, rb, core, h1, h2 = (net[n] for n in ("ra", "rb", "core", "h1", "h2"))
    s = net.data["spi"]

    def on_core(action):
        """What crosses the core, on both of its interfaces, while action() runs."""
        res = {}
        second = []
        first = capture(core, "eth0", during=lambda: second.extend(
            capture(core, "eth1", during=lambda: res.update(v=action()))))
        return res["v"], first + second

    c.section("Tunnel mode: site to site")
    ok, frames = on_core(lambda: ping(h1, H2, count=3))
    c.expect("h1 can ping h2", ok,
             "per direction: a state (SA) on both routers, an `out` policy on the sender and a `fwd` policy on\n"
             "the receiver. ip -s xfrm state shows whether packets use an SA; /proc/net/xfrm_stat counts drops")
    c.expect("h2 can ping h1", lambda: ping(h2, H1))
    pkts = esp(frames)
    ab = [e for e in pkts if (e.ip.src, e.ip.dst) == (RA, RB)]
    ba = [e for e in pkts if (e.ip.src, e.ip.dst) == (RB, RA)]
    c.expect(f"the core sees ESP (protocol 50) between {RA} and {RB} in both directions", bool(ab and ba),
             f"core saw: {pkts[:4] or [ip for f in frames if (ip := ipv4(f))][:4]}")
    c.expect(f"with SPI {s['tun_ab']:#x} from ra to rb and {s['tun_ba']:#x} from rb to ra",
             bool(ab and ba) and all(e.spi == s["tun_ab"] for e in ab) and all(e.spi == s["tun_ba"] for e in ba),
             f"SPIs seen: ra > rb {sorted({hex(e.spi) for e in ab})}, rb > ra {sorted({hex(e.spi) for e in ba})}")
    seqs = [e.seq for e in ab]
    c.expect("each direction numbers its packets: the sequence number goes up by one per packet",
             len(seqs) >= 3 and all(y == x + 1 for x, y in zip(seqs, seqs[1:])), f"ra > rb: {seqs}")
    clear = [ip for f in frames if (ip := ipv4(f)) and (ip.proto != ESP or "10.12." in ip.src + ip.dst)]
    c.expect("and nothing else: no ICMP, no 10.12 address", bool(pkts) and not clear, f"{clear[:3]}")

    c.section("Policy is enforced on the way in, too")
    spoof = eth_frame(ra.mac("eth1"), core.mac("eth0"), 0x0800, vpnpeer.echo_request(H2, H1, 7))
    got = capture(h1, "eth0", during=lambda: inject(core, "eth0", spoof, spoof))
    arrived = [m for f in got if f.pkttype != "outgoing" and (m := icmp(f)) and m.type == 8 and m.ip.src == H2]
    c.expect(f"a packet that claims to come from {H2} but reaches ra unencrypted is not forwarded to h1",
             ok and not arrived, "the `fwd` policy says that packets from site B's LAN must have come through the SA")

    c.section("A recording is not accepted twice")
    res = {}

    def record_and_replay():
        seen = capture(core, "eth1", during=lambda: ping(h1, H2))
        rec = [f for f in seen if f.pkttype == "outgoing" and (ip := ipv4(f)) and ip.proto == ESP and ip.dst == RB]
        res["recorded"] = len(rec)
        if rec:
            inject(core, "eth1", rec[0].raw)        # the same bytes, a second time

    got = capture(h2, "eth0", during=record_and_replay)
    reqs = [m for f in got if f.pkttype != "outgoing" and (m := icmp(f)) and m.type == 8]
    c.expect("the core sends rb an ESP packet a second time, unchanged: h2 receives the echo request in it once",
             res["recorded"] == 1 and len(reqs) == 1,
             f"ESP packets recorded: {res['recorded']}, echo requests that reached h2: {len(reqs)}\n"
             "the packet is genuine, so it decrypts. Look at replay-window in `ip xfrm state`")

    c.section("Transport mode: the routers' own traffic")
    (outcome, text), frames = on_core(lambda: tcp_probe(ra, RB, PORT))
    c.expect(f"ra can open a TCP connection to {RB}:{PORT} and is greeted by rb",
             outcome == "open" and "rb" in text, f"probe: {outcome} {text}")
    pkts = esp(frames)
    ab = [e for e in pkts if (e.ip.src, e.ip.dst) == (RA, RB)]
    ba = [e for e in pkts if (e.ip.src, e.ip.dst) == (RB, RA)]
    c.expect(f"that connection crosses the core as ESP with SPI {s['tr_ab']:#x} / {s['tr_ba']:#x}",
             bool(ab and ba) and all(e.spi == s["tr_ab"] for e in ab) and all(e.spi == s["tr_ba"] for e in ba),
             f"SPIs seen: ra > rb {sorted({hex(e.spi) for e in ab})}, rb > ra {sorted({hex(e.spi) for e in ba})}")
    seen = [t for f in frames if (t := tcp(f)) and PORT in (t.sport, t.dport)]
    c.expect("no TCP header is visible on the core", outcome == "open" and not seen, f"{seen[:3]}")
    c.expect("ping between the routers' public addresses still works, unencrypted: the policy is for that port only",
             lambda: ping(ra, RB))
    c.expect("and the tunnel still carries h1 <-> h2", lambda: ping(h1, H2) and ping(h2, H1))

    c.section("Understanding")
    c.ask("IP protocol number of ESP?", 50, kind="int")
    c.ask("How long is an SPI in bits?", 32, kind="int")
    c.ask("Who chooses the SPI of an SA: the sender or the receiver of its "
          "packets (sender/receiver)?", "receiver")
    c.ask("In tunnel mode, can the core see h1's and h2's addresses (yes/no)?", "no")
    c.ask("In transport mode, can the core see which TCP port is in use (yes/no)?", "no")
    c.ask("rb decapsulates a packet for h2 and forwards it. Which policy "
          "direction does the kernel check it against (in/out/fwd)?", "fwd")
    c.ask("An `out` policy matches a packet, but there is no SA for its "
          "template and no key daemon running. Is the packet sent in the clear (yes/no)?", "no")
    c.ask("Which UDP port does IKE use to negotiate SAs?", 500, kind="int")
    c.ask("ESP has no ports, so it cannot cross a NAPT as it is. Which UDP "
          "port carries ESP in UDP (NAT traversal)?", 4500, kind="int")
