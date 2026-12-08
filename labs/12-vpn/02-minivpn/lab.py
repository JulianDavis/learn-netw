import os
import re
import sys

from netlab import vpnpeer
from netlab.checks import HERE, capture, icmp, inner_packet, ping, running, udp, wait_for
from netlab.core import STATE_DIR

TITLE = "Writing a VPN: TUN, UDP and an authenticated cipher"
REQUIRES = ["ip", "gcc", "make", "tcpdump"]

A, B = "192.0.2.1", "192.0.2.2"                 # the network the VPN crosses
TA, TB = "10.12.20.1", "10.12.20.2"             # inside the learner's tunnel
CA, CB = "10.12.21.1", "10.12.21.2"             # inside the one the check builds
PORT, CPORT = 7000, 7001
KEY = STATE_DIR / "minivpn.key"
WRONG = STATE_DIR / "minivpn-wrong.key"
PEER = HERE / "vpnpeer.py"
OVERHEAD = 20 + 8 + 12 + 16                     # IPv4, UDP, header, tag
MTU = 1500 - OVERHEAD
REPLY, NONE = "reply", "none"


def build(net):
    a, b = net.node("a"), net.node("b")
    net.link(a, b, a_ip=f"{A}/24", b_ip=f"{B}/24")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    KEY.write_text(os.urandom(32).hex() + "\n")


def show(net):
    print(f"  a {A} ---- {B} b")
    print(f"  the key both ends share: {KEY}")
    print("  b's end, in a terminal of its own (it prints every datagram it rejects, and why):")
    print(f"    netlab sh b python3 {PEER} serve tun0 1 {PORT} {A} {PORT} {KEY}")
    print(f"    netlab sh b ip addr add {TB}/24 dev tun0 && netlab sh b ip link set tun0 up")
    print("  a's end, your program:")
    print(f"    netlab sh a ./bin/minivpn tun0 0 {PORT} {B} {PORT} {KEY}")
    print(f"    netlab sh a ip addr add {TA}/24 dev tun0 && netlab sh a ip link set tun0 up")
    print(f"  netlab check starts both ends itself, with its own device (chk0) and port ({CPORT}).")


def checks(net, c):
    binary = c.build("minivpn")
    if not binary:
        return
    a, b = net["a"], net["b"]
    key = vpnpeer.read_key(KEY)

    with running(a, [binary, "chk0", 0, CPORT, B, CPORT, KEY], startup=0.6) as p:
        c.section("The device")
        info = a.link("chk0") or {}
        c.expect("minivpn keeps running and a has a TUN interface",
                 not p.early_exit and info.get("link_type") == "none", p.output[-300:] or "no interface chk0 on a")
        if p.early_exit or not info:
            return

        # Part one: the other end is the course's implementation.
        res = {}
        with running(b, [sys.executable, PEER, "serve", "chk0", 1, CPORT, A, CPORT, KEY], startup=0.3) as peer:
            wait_for(lambda: b.link("chk0"), timeout=5)
            b.must(f"ip addr add {CB}/24 dev chk0")
            b.must(f"ip link set chk0 mtu {MTU} up")

            def first_packets():
                a.must(f"ip addr add {CA}/24 dev chk0")
                a.must(f"ip link set chk0 mtu {MTU} up")
                res.update(ok=ping(a, CB, count=3))

            frames = capture(a, "eth0", during=first_packets)
            res.update(back=ping(b, CA, count=2), big=ping(a, CB, size=MTU - 28) and ping(b, CA, size=MTU - 28))
        said = "the other end reported:\n" + peer.output[-400:] if "drop" in peer.output else ""

        c.section("Talking to another implementation")
        sent = [u.data for f in frames if f.pkttype == "outgoing" and (u := udp(f))
                and (u.ip.src, u.ip.dst, u.dport) == (A, B, CPORT)]
        c.expect(f"a can ping {CB} through the VPN", res["ok"],
                 said or "run b's end yourself, as `netlab status` shows: it prints why it rejects a datagram")
        c.expect(f"what a sends is UDP {A} > {B}:{CPORT}, each datagram starting with 01 00 00 00",
                 bool(sent) and all(d[:4] == b"\x01\x00\x00\x00" for d in sent),
                 f"first bytes: {sorted({d[:4].hex() for d in sent})}")
        counters = [int.from_bytes(d[4:12], "big") for d in sent if len(d) >= 12]
        c.expect("the counter is big-endian, 1 in the first datagram, and one more in each that follows",
                 bool(counters) and counters == list(range(1, len(counters) + 1)), f"counters: {counters[:8]}")
        plain = [(d, vpnpeer.open_(key, d[:12], d[:12], d[12:])) for d in sent]
        c.expect("each decrypts under the shared key, with the header as nonce and as associated data",
                 bool(plain) and all(pkt is not None for _, pkt in plain),
                 "chapoly_seal(out + 12, key, header, header, 12, packet, len)")
        echo = [(d, pkt) for d, pkt in plain if pkt and (w := inner_packet(pkt)) and (m := icmp(w)) and m.type == 8]
        c.expect(f"an echo request travels as {12 + 84 + 16} bytes: the header, the 84-byte packet, the tag",
                 bool(echo) and all(len(pkt) == 84 and len(d) == 12 + 84 + 16 for d, pkt in echo),
                 f"(datagram, packet) lengths: {[(len(d), len(pkt)) for d, pkt in echo][:4]}")
        c.expect("and nothing of the packet is readable on the wire",
                 bool(echo) and all(pkt[20:] not in d and pkt[12:20] not in d for d, pkt in echo))
        c.expect(f"b can ping {CA}: datagrams from the peer are decrypted and delivered", res["back"], said)
        c.expect(f"pings that fill the tunnel's MTU of {MTU} pass in both directions", res["big"])

        # Part two: hand-made datagrams, sent from b.
        c.section("What it must not accept")
        WRONG.write_text(os.urandom(32).hex() + "\n")

        def probe(*steps, keyfile=KEY):
            """What each step got ("reply" or "none"), in order, and the
            (sender, counter) of every valid datagram that came back."""
            r = b.run([sys.executable, PEER, "probe", 1, CPORT, A, CPORT, keyfile, CB, CA] + list(steps),
                      timeout=len(steps) * 2 + 5)
            got = [m[1] for m in re.finditer(r"^\w+:\d+ (reply|none)$", r.out, re.M)]
            rx = [(int(m[1]), int(m[2])) for m in re.finditer(r"rx sender=(\d+) counter=(\d+)", r.out)]
            return got + ["?"] * (len(steps) - len(got)), rx

        try:
            got, rx = probe("ok:1000", "ok:1000", "ok:1002", "ok:1001", "ok:1001", "ok:900")
            c.expect("a well-formed datagram with counter 1000 is accepted: the echo in it is answered",
                     got[0] == REPLY, f"sent 1000, 1000, 1002, 1001, 1001, 900: {got}")
            c.expect("the answer carries sender ID 0, and minivpn's counter keeps rising",
                     bool(rx) and all(s == 0 for s, _ in rx) and all(x < y for (_, x), (_, y) in zip(rx, rx[1:])),
                     f"(sender, counter) of what came back: {rx}")
            c.expect("the same datagram a second time is not: a recording cannot be played back",
                     got[:2] == [REPLY, NONE])
            c.expect("counters may arrive out of order (1002, then 1001), each only once",
                     got[2:5] == [REPLY, REPLY, NONE], f"1002, 1001, 1001: {got[2:5]}")
            c.expect("900 is too far below the highest counter seen to tell, and is dropped", got[5] == NONE)

            got, _ = probe("flip:1020", "tagflip:1021", "hdrflip:1023", "ok:1020")
            c.expect("a datagram with one bit changed, in the ciphertext, the tag or the header, is dropped",
                     got[:3] == [NONE] * 3, f"ciphertext, tag, header: {got[:3]}")
            c.expect("and does not use up its counter: the genuine 1020 is still accepted afterwards",
                     got[:3] == [NONE] * 3 and got[3] == REPLY)
            got, _ = probe(f"tagflip:{1 << 40}", "ok:1030")
            c.expect("a forged datagram with an enormous counter does not move the window",
                     got == [NONE, REPLY], f"forged 2^40, then genuine 1030: {got}\n"
                     "verify the tag first; look at the counter only if it holds")
            got, _ = probe("ok:1040", keyfile=WRONG)
            c.expect("a datagram sealed with another key is dropped", got == [NONE])
            got, _ = probe("self:1050", "type:1051")
            c.expect("one sealed with the right key but carrying minivpn's own sender ID is dropped:\n"
                     "      its own packets cannot be reflected back at it", got[0] == NONE)
            c.expect("so is one with message type 2", got[1] == NONE)

            got, _ = probe("ok:1100", "ok:1099", "ok:1037", "ok:1036", "ok:1164", "ok:1163", "ok:1100",
                           "ok:5000", "ok:4990")
            c.expect("the window is 64 wide: with 1100 the highest seen, 1037 is accepted and 1036 is not",
                     got[:4] == [REPLY, REPLY, REPLY, NONE], f"1100, 1099, 1037, 1036: {got[:4]}")
            c.expect("a jump of exactly 64, to 1164, leaves no stale bits behind: 1163 is new, 1100 is now too old",
                     got[4:7] == [REPLY, REPLY, NONE],
                     f"1164, 1163, 1100: {got[4:7]}\nwhat does `seen << shift` do when shift is 64?")
            c.expect("nor does a jump of thousands, to 5000: 4990 is accepted", got[7:] == [REPLY, REPLY],
                     f"5000, 4990: {got[7:]}")
            got, _ = probe("short:0", "short:11", "short:27", "ok:5001")
            c.expect("after datagrams of 0, 11 and 27 bytes, minivpn is alive and still forwards",
                     p.poll() is None and got == [NONE, NONE, NONE, REPLY], f"{got}")
        finally:
            WRONG.unlink(missing_ok=True)

    c.section("Understanding")
    c.ask("How many bytes does this VPN add to each IP packet it carries, "
          "counting the outer IP and UDP headers?", OVERHEAD, kind="int")
    c.ask("Largest MTU for the tun device such that the outer packet still fits "
          "a 1500-byte link?", MTU, kind="int")
    c.ask("You stop minivpn and start it again; the peer keeps running. Do the "
          "peer's pings to a get an answer straight away (yes/no)?", "no")
    c.ask("After such a restart, minivpn seals new packets under (key, nonce) "
          "pairs it has used before. Is that safe (yes/no)?", "no")
    c.ask("Which part of a datagram stops someone from changing the counter of "
          "a recording to make it look new (counter/id/tag)?", "tag")
    c.ask("An observer records every datagram and learns the key a year later. "
          "Can they then read the recording (yes/no)?", "yes")
    c.ask("Does a receiver in this protocol care which IP address a valid "
          "datagram came from (yes/no)?", "no")
