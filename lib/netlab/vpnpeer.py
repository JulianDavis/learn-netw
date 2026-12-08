#!/usr/bin/env python3
"""The other end of lab 12.2's toy VPN, and a tester for it.

    vpnpeer.py serve IFNAME ID PORT PEER_IP PEER_PORT KEYFILE
        Be a peer: create the TUN device IFNAME, and carry packets between it
        and the UDP socket. Prints a line for every datagram it rejects.

    vpnpeer.py probe ID PORT PEER_IP PEER_PORT KEYFILE SRC DST STEP...
        Send hand-made datagrams, each carrying an ICMP echo request from SRC
        to DST, and report for each whether an echo reply came back through
        the VPN. A STEP is NAME:COUNTER; NAME says what is wrong with it:
            ok        nothing
            flip      one ciphertext bit flipped
            tagflip   one bit of the tag flipped
            hdrflip   the counter in the header changed after encryption
            self      the peer's own sender ID instead of ours
            type      message type 2
            short     a datagram of COUNTER bytes
        Output: one line per step, "NAME:COUNTER reply" or "NAME:COUNTER none",
        and "rx sender=S counter=N len=L" for every valid datagram received.

    vpnpeer.py selftest
        Check the cipher against the test vector of RFC 8439.

The protocol. One UDP datagram carries one IP packet:

    byte 0       message type, 1
    byte 1       sender ID, 0 or 1 (the two peers have different IDs)
    bytes 2-3    zero
    bytes 4-11   counter, big-endian, 1 for the sender's first packet, then +1
    then         the IP packet, encrypted with ChaCha20-Poly1305 (RFC 8439)
    last 16      the authentication tag

The key is the 32-byte pre-shared key. The 12-byte header is the nonce, and
it is also the associated data, so it is authenticated. A receiver accepts a
counter once, within a window of 64 below the highest it has seen.
"""
import fcntl
import os
import select
import socket
import struct
import sys

M32 = 0xFFFFFFFF
WINDOW = 64


# --- ChaCha20-Poly1305 -------------------------------------------------------

def _rotl(v, n):
    return ((v << n) & M32) | (v >> (32 - n))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key, counter, nonce):
    init = list(struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    s = init[:]
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12); _quarter(s, 1, 5, 9, 13); _quarter(s, 2, 6, 10, 14); _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15); _quarter(s, 1, 6, 11, 12); _quarter(s, 2, 7, 8, 13); _quarter(s, 3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & M32 for a, b in zip(s, init)))


def chacha20(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], block))
    return bytes(out)


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc, p = 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _mac_input(aad, ct):
    return aad + b"\0" * (-len(aad) % 16) + ct + b"\0" * (-len(ct) % 16) + struct.pack("<QQ", len(aad), len(ct))


def seal(key, nonce, aad, plaintext):
    ct = chacha20(key, 1, nonce, plaintext)
    return ct + poly1305(chacha20_block(key, 0, nonce)[:32], _mac_input(aad, ct))


def open_(key, nonce, aad, sealed):
    """The plaintext, or None if the tag does not verify."""
    if len(sealed) < 16:
        return None
    ct, tag = sealed[:-16], sealed[-16:]
    want = poly1305(chacha20_block(key, 0, nonce)[:32], _mac_input(aad, ct))
    diff = 0
    for a, b in zip(want, tag):
        diff |= a ^ b
    return chacha20(key, 1, nonce, ct) if diff == 0 else None


def selftest():
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
    out = seal(key, nonce, aad, pt)
    return (out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
            and out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691" and open_(key, nonce, aad, out) == pt)


# --- the protocol ------------------------------------------------------------

def header(sender, counter, kind=1):
    return bytes([kind, sender, 0, 0]) + counter.to_bytes(8, "big")


def encode(key, sender, counter, packet, kind=1):
    h = header(sender, counter, kind)
    return h + seal(key, h, h, packet)


class Receiver:
    """Decode datagrams from the peer, with the anti-replay window."""

    def __init__(self, key, own_id):
        self.key, self.own_id, self.top, self.seen = key, own_id, 0, 0

    def decode(self, dgram):
        """(packet, None) or (None, reason)."""
        if len(dgram) < 28:
            return None, "too short"
        if dgram[0] != 1 or dgram[2:4] != b"\0\0":
            return None, "not a data message"
        if dgram[1] == self.own_id or dgram[1] > 1:
            return None, "wrong sender ID"
        packet = open_(self.key, dgram[:12], dgram[:12], dgram[12:])
        if packet is None:
            return None, "bad tag"
        counter = int.from_bytes(dgram[4:12], "big")
        if counter > self.top:
            shift = counter - self.top
            self.seen = ((self.seen << shift) | 1) & ((1 << WINDOW) - 1) if shift < WINDOW else 1
            self.top = counter
        elif self.top - counter >= WINDOW:
            return None, "too old"
        elif self.seen >> (self.top - counter) & 1:
            return None, "replay"
        else:
            self.seen |= 1 << (self.top - counter)
        return packet, None


def read_key(path):
    key = bytes.fromhex(open(path).read().strip())
    if len(key) != 32:
        sys.exit("vpnpeer.py: the key file must hold 64 hex digits")
    return key


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def echo_request(src, dst, seq):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x5650, seq) + b"minivpn probe payload"
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), seq, 0, 64, 1, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + icmp


def serve(ifname, own_id, port, peer, key):
    tun = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH", ifname.encode(), 0x1001))   # TUNSETIFF, IFF_TUN | IFF_NO_PI
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    rx, counter = Receiver(key, own_id), 0
    print(f"{ifname} ready", flush=True)
    while True:
        ready, _, _ = select.select([tun, sock], [], [])
        if tun in ready:
            packet = os.read(tun, 65535)
            counter += 1
            sock.sendto(encode(key, own_id, counter, packet), peer)
        if sock in ready:
            dgram, addr = sock.recvfrom(65535)
            packet, why = rx.decode(dgram)
            if packet is None:
                print(f"drop from {addr[0]}: {why}", flush=True)
            else:
                try:
                    os.write(tun, packet)
                except OSError as e:
                    print(f"cannot deliver a {len(packet)}-byte packet: {e}", flush=True)


def probe(own_id, port, peer, key, src, dst, steps):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    rx = Receiver(key, own_id)
    for seq, step in enumerate(steps, 1):
        name, _, num = step.partition(":")
        counter = int(num, 0)
        if name == "short":
            dgram = (header(own_id, 1) + b"\0" * 64)[:counter]
        else:
            sender = 1 - own_id if name == "self" else own_id
            dgram = bytearray(encode(key, sender, counter, echo_request(src, dst, seq), kind=2 if name == "type" else 1))
            if name == "flip":
                dgram[20] ^= 0x01
            elif name == "tagflip":
                dgram[-1] ^= 0x80
            elif name == "hdrflip":
                dgram[11] ^= 0x01
            elif name not in ("ok", "self", "type"):
                sys.exit(f"vpnpeer.py: unknown step {name!r}")
        sock.sendto(bytes(dgram), peer)
        answered = False
        sock.settimeout(0.4)
        try:
            while True:
                reply, _ = sock.recvfrom(65535)
                packet, why = rx.decode(reply)
                if packet is None:
                    print(f"rx invalid: {why}")
                    continue
                print(f"rx sender={reply[1]} counter={int.from_bytes(reply[4:12], 'big')} len={len(reply)}")
                if (len(packet) >= 28 and packet[9] == 1 and packet[20] == 0
                        and struct.unpack("!H", packet[26:28])[0] == seq):
                    answered = True
                    sock.settimeout(0.05)       # collect anything else that is on its way, briefly
        except socket.timeout:
            pass
        print(f"{step} {'reply' if answered else 'none'}", flush=True)


def main(argv):
    if argv[:1] == ["selftest"]:
        ok = selftest()
        print("ok" if ok else "FAILED")
        return 0 if ok else 1
    if argv[:1] == ["serve"] and len(argv) == 7:
        serve(argv[1], int(argv[2]), int(argv[3]), (argv[4], int(argv[5])), read_key(argv[6]))
    elif argv[:1] == ["probe"] and len(argv) >= 8:
        probe(int(argv[1]), int(argv[2]), (argv[3], int(argv[4])), read_key(argv[5]), argv[6], argv[7], argv[8:])
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        pass
