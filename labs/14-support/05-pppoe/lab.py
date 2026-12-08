import json
import random
import sys
import time

from netlab import pppoe
from netlab.checks import HERE, capture
from netlab.core import STATE_DIR

TITLE = "PPPoE: a dial-up session on an Ethernet"
REQUIRES = ["ip"]

PPPOE = HERE / "pppoe.py"


def build(net):
    tag = lambda: f"{random.randrange(0x10000):04x}"
    isp = random.choice(["acme-isp", "fibrenet", "citylink", "openreach"])
    d = net.data
    d.update(
        ac_name=f"{isp}-bras-{random.randrange(1, 40):02d}",
        service=random.choice(["internet", "voip", "", f"{isp}-adsl"]),
        session=random.randrange(1, 0xff00),
        username=f"user{random.randrange(1000, 9999)}@{isp}.example",
        password=f"pw-{tag()}-{tag()}",
        ac_ip=f"100.64.{random.randrange(0, 255)}.1",
        client_ip=f"100.64.{random.randrange(0, 255)}.{random.randrange(2, 250)}",
        ac_magic=random.randrange(1, 0xffffffff),
        client_magic=random.randrange(1, 0xffffffff),
        mru=random.choice([1492, 1480, 1460]))

    h1, bras = net.node("h1"), net.node("bras")
    net.link(h1, bras, a_if="eth0", b_if="eth0")

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    conf = {k: d[k] for k in ("ac_name", "service", "session", "username", "password",
                              "ac_ip", "client_ip", "ac_magic", "client_magic", "mru")}
    conf["interval"] = 2
    path = STATE_DIR / "pppoe.json"
    path.write_text(json.dumps(conf))
    bras.spawn([sys.executable, PPPOE, "ac", "eth0", path], name="pppoe-ac")
    time.sleep(0.3)
    h1.spawn([sys.executable, PPPOE, "client", "eth0", path], name="pppoe-client")
    time.sleep(0.3)


def show(net):
    print("  h1 -- bras, back to back, no IP addresses on either: PPP runs on the bare Ethernet")
    print("  bras runs an access concentrator; h1 dials in, sends one datagram and hangs up,")
    print("  every 2 seconds")
    print("  watch it:  netlab sh h1 tcpdump -l -i eth0 -e -n -XX 'pppoed or pppoes'")
    print("  (pppoed: discovery, EtherType 0x8863; pppoes: session, 0x8864; in that order,")
    print("   because `pppoes` changes how the rest of a filter is read)")


def collect(net):
    """One run's worth of PPPoE frames, as pppoe.Frame, captured on bras."""
    frames = capture(net["bras"], "eth0", during=lambda: time.sleep(3.0), max_seconds=6)
    out = []
    for f in frames:
        if f.ethertype in (pppoe.DISCOVERY, pppoe.SESSION) and len(f.raw) >= 20:
            try:
                out.append(pppoe.Frame(f.raw))
            except Exception:
                pass
    return out


def checks(net, c):
    d = net.data
    frames = collect(net)
    disc = [f for f in frames if f.ethertype == pppoe.DISCOVERY]
    sess = [f for f in frames if f.ethertype == pppoe.SESSION]
    codes = {f.code for f in disc}

    def ppp_of(proto, code):
        return [f for f in sess if f.protocol == proto and f.ppp and f.control()[0] == code]

    c.section("The lab is running")
    c.expect("the discovery stage happens: PADI, PADO, PADR, PADS all seen (EtherType 0x8863)",
             {pppoe.PADI, pppoe.PADO, pppoe.PADR, pppoe.PADS} <= codes,
             f"discovery codes seen: {sorted(hex(x) for x in codes)} (nothing captured means the "
             "client and concentrator are not talking)")
    pads = [f for f in disc if f.code == pppoe.PADS]
    c.expect(f"the session the concentrator grants has ID {d['session']}",
             bool(pads) and pads[0].session == d["session"],
             f"PADS session: {pads[0].session if pads else 'no PADS'}")
    c.expect("the session stage carries LCP, PAP and IPCP (EtherType 0x8864)",
             {pppoe.LCP, pppoe.PAP, pppoe.IPCP} <= {f.protocol for f in sess},
             f"PPP protocols seen: {sorted(hex(p) for p in {f.protocol for f in sess})}")
    pap = ppp_of(pppoe.PAP, pppoe.PAP_REQ)
    c.expect("PAP sends the username and password across the link in the clear",
             bool(pap) and d["username"].encode() in pap[0].ppp and d["password"].encode() in pap[0].ppp,
             "no PAP Authenticate-Request with the credentials was captured"
             if not pap else f"PAP request payload: {pap[0].ppp!r}")
    ipcp = ppp_of(pppoe.IPCP, pppoe.CONF_NAK)
    c.expect(f"IPCP steers the client to its address, {d['client_ip']}",
             any(pppoe.options(f.control()[2]).get(pppoe.IPCP_ADDR) ==
                 bytes(int(x) for x in d["client_ip"].split(".")) for f in ipcp),
             "no IPCP Configure-Nak carrying the client address was captured")

    inner = [f.ppp for f in sess if f.protocol == pppoe.IPV4 and len(f.ppp) >= 28]
    whole = lambda p: (p[0] == 0x45 and int.from_bytes(p[2:4], "big") == len(p) and pppoe.checksum(p[:20]) == 0
                       and int.from_bytes(p[24:26], "big") == len(p) - 20)
    c.expect("once IPCP is done, IPv4 packets cross the session in both directions (PPP protocol 0x0021)",
             {p[12:16] for p in inner if whole(p)} == {bytes(int(x) for x in d[k].split("."))
                                                        for k in ("client_ip", "ac_ip")},
             f"{len(inner)} IPv4 packet(s) in session frames, {sum(map(whole, inner))} of them well-formed")

    c.section("What the exchange tells you")
    c.ask("Watch a PADI go out and a PADO come back. What AC-Name does the concentrator give?",
          d["ac_name"])
    c.ask(f"Which session ID does the PADS assign?", d["session"], kind="int")
    c.ask("PAP carries the login in plain text. Which username does the client send?", d["username"])
    c.ask("And the password? (this is the point: PAP hides nothing)", d["password"])
    c.ask("Which IPv4 address does the client end up with, from IPCP?", d["client_ip"], kind="ip")
    c.ask("Which MRU does the client ask for in its LCP Configure-Request?", d["mru"], kind="int")
    c.ask("EtherType of the discovery stage (hex)?", 0x8863, kind="hex")
    c.ask("EtherType of the session stage (hex)?", 0x8864, kind="hex")
    c.ask("Inside a session frame, which 2-byte PPP protocol number marks LCP (hex)?", 0xc021, kind="hex")
    c.ask("And IPCP (hex)?", 0x8021, kind="hex")
    c.ask("The PPPoE header is 6 bytes and the PPP protocol field 2. How many bytes does that "
          "leave for an IP packet in an Ethernet payload of 1500?", 1492, kind="int")
    c.ask("Which PADx message tears a session down? Give its code byte (hex).", 0xa7, kind="hex")
