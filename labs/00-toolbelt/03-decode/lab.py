import random
import struct

TITLE = "Decoding a frame by hand"


def ip_checksum(hdr):
    s = sum(struct.unpack(f"!{len(hdr) // 2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def make_frame(rnd):
    """A random Ethernet / IPv4 / UDP frame plus the facts the checks ask about."""
    dst = bytes([0x52, 0x54, 0x00] + [rnd.randrange(256) for _ in range(3)])
    src = bytes([0x08, 0x00, 0x27] + [rnd.randrange(256) for _ in range(3)])
    sip = bytes([192, 168, rnd.randrange(1, 255), rnd.randrange(2, 255)])
    dip = bytes([10, rnd.randrange(256), rnd.randrange(256), rnd.randrange(1, 255)])
    ttl = rnd.choice([1, 63, 64, 127, 128, 255])
    sport = rnd.randrange(32768, 61000)
    dport = rnd.choice([53, 67, 123, 161, 514, 1900, 5353])
    df = rnd.choice([True, False])
    payload = f"netlab-{rnd.randrange(16 ** 6):06x}".encode()

    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), rnd.randrange(65536),
                     0x4000 if df else 0, ttl, 17, 0, sip, dip)
    ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
    frame = dst + src + b"\x08\x00" + ip + udp

    def mac(b): return ":".join(f"{x:02x}" for x in b)
    def dotted(b): return ".".join(str(x) for x in b)
    return {
        "hex": frame.hex(), "dst": mac(dst), "src": mac(src), "sip": dotted(sip),
        "dip": dotted(dip), "ttl": ttl, "sport": sport, "dport": dport,
        "total_len": 20 + len(udp), "df": "yes" if df else "no", "payload": payload.decode(),
    }


def build(net):
    net.data.update(make_frame(random.Random()))


def show(net):
    raw = bytes.fromhex(net.data["hex"])
    print("  One captured Ethernet frame:\n")
    for off in range(0, len(raw), 16):
        chunk = raw[off:off + 16].hex()
        words = " ".join(chunk[i:i + 4] for i in range(0, len(chunk), 4))
        print(f"    0x{off:04x}:  {words}")
    print()


def checks(net, c):
    d = net.data
    c.section("Ethernet")
    c.ask("Destination MAC?", d["dst"], kind="mac")
    c.ask("Source MAC?", d["src"], kind="mac")
    c.ask("EtherType (hex)?", 0x0800, kind="hex")
    c.section("IPv4")
    c.ask("IP header length in bytes?", 20, kind="int")
    c.ask("Total length field (decimal)?", d["total_len"], kind="int")
    c.ask("Is the Don't Fragment bit set (yes/no)?", d["df"])
    c.ask("TTL (decimal)?", d["ttl"], kind="int")
    c.ask("Protocol number (decimal)?", 17, kind="int")
    c.ask("Source IP address?", d["sip"], kind="ip")
    c.ask("Destination IP address?", d["dip"], kind="ip")
    c.section("UDP")
    c.ask("Source port (decimal)?", d["sport"], kind="int")
    c.ask("Destination port (decimal)?", d["dport"], kind="int")
    c.ask("Payload as ASCII text?", d["payload"])
