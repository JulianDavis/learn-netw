"""What lab.py files use to verify the learner's work.

    def checks(net, c):
        c.expect("h1 can ping h2", lambda: ping(net["h1"], "10.0.0.2"))
        c.ask("EtherType of ARP (hex)?", 0x0806, kind="hex")
"""
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .core import LABS, SOLUTIONS, LabError, load_progress, save_progress, sh

HERE = Path(__file__).resolve().parent
TTY = sys.stdout.isatty()


def _c(code, s):
    return f"\033[{code}m{s}\033[0m" if TTY else s


def green(s): return _c("32", s)
def red(s): return _c("31", s)
def bold(s): return _c("1", s)
def dim(s): return _c("2", s)


# --- answers -------------------------------------------------------------

def _norm(kind, value):
    if kind == "mac":
        return str(value).strip().lower().replace("-", ":")
    if kind == "hex":
        return value if isinstance(value, int) else int(str(value).strip(), 16)
    if kind == "int":
        return value if isinstance(value, int) else int(str(value).strip())
    if kind == "ip":
        return str(ipaddress.ip_address(str(value).strip()))
    return " ".join(str(value).lower().split())


class Checker:
    """Collects pass/fail results for one `netlab check` run."""

    def __init__(self, lab_id, solution=False, auto=False, record=True):
        self.lab = lab_id
        self.lab_dir = LABS / lab_id
        # where C sources are built from: the learner's lab dir, or the reference solution
        self.src_dir = (SOLUTIONS if solution else LABS) / lab_id
        self.auto = auto        # selftest: accept questions without asking
        self.record = record
        self.count = 0
        self.failed = 0
        self.progress = load_progress()

    @property
    def passed(self):
        return self.count > 0 and self.failed == 0

    def section(self, title):
        print("\n" + bold(title))

    def expect(self, desc, cond, hint=None):
        """Record one check. `cond` is a bool or a zero-argument callable."""
        try:
            ok = bool(cond() if callable(cond) else cond)
        except LabError as e:
            ok, hint = False, str(e)
        except Exception as e:  # a crashing check is a failed check, not a traceback
            ok, hint = False, f"check crashed: {e!r}"
        self.count += 1
        if ok:
            print(f"  {green('✔')} {desc}")
        else:
            self.failed += 1
            print(f"  {red('✘')} {desc}")
            if hint:
                for line in str(hint).splitlines():
                    print(f"      {dim(line)}")
        return ok

    def ask(self, prompt, answer, kind="text", hint=None):
        """Ask a question at the terminal. kind: text | mac | hex | int | ip.
        `answer` may be a list of acceptable answers. Correct answers are
        remembered, so they are not asked again on the next run."""
        answers = answer if isinstance(answer, (list, tuple, set)) else [answer]
        want = {_norm(kind, a) for a in answers}
        key = hashlib.sha1(f"{prompt}|{sorted(map(str, want))}".encode()).hexdigest()[:16]
        known = self.progress["answers"].setdefault(self.lab, [])
        self.count += 1
        if self.auto or key in known:
            print(f"  {green('✔')} {prompt} {dim('(answered)')}")
            return True
        if not sys.stdin.isatty():
            self.failed += 1
            print(f"  {red('✘')} {prompt} {dim('(needs an interactive terminal)')}")
            return False
        try:
            got = input(f"  ? {prompt}\n    > ")
            ok = _norm(kind, got) in want
        except (EOFError, ValueError):
            ok = False
        if ok:
            print(f"  {green('✔')} correct")
            known.append(key)
            if self.record:
                save_progress(self.progress)
        else:
            self.failed += 1
            print(f"  {red('✘')} not what I expected" + (f"\n      {dim(hint)}" if hint else ""))
        return ok

    def build(self, prog):
        """Compile <prog>.c from the lab directory. Returns the binary path, or None."""
        src = self.src_dir / f"{prog}.c"
        if not src.exists():
            self.expect(f"{prog}.c exists", False, f"expected {src}")
            return None
        argv = ["make", "-s", "-f", str(LABS / "common.mk"), "-C", str(self.src_dir), f"bin/{prog}"]
        uid = os.environ.get("SUDO_UID")
        if uid and os.geteuid() == 0:   # build as the real user so bin/ is not root-owned
            argv = ["sudo", "-u", f"#{uid}"] + argv
        r = sh(argv, timeout=120)
        self.expect(f"{prog}.c compiles", r.ok, (r.err or r.out).strip()[-3000:])
        return str(self.src_dir / "bin" / prog) if r.ok else None


# --- probing the network -------------------------------------------------

def ping(node, dst, count=1, wait=1, iface=None, size=None):
    argv = ["ping", "-n", "-c", count, "-W", wait]
    if iface:
        argv += ["-I", iface]
    if size is not None:
        argv += ["-s", size]
    return node.run(argv + [dst], timeout=count * (wait + 1) + 3).ok


def wait_for(cond, timeout=5.0, interval=0.2):
    """Poll cond() until it is truthy or the timeout passes. Returns the last value."""
    end = time.monotonic() + timeout
    while True:
        v = cond()
        if v or time.monotonic() >= end:
            return v
        time.sleep(interval)


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def eth_frame(dst, src, ethertype, payload=b""):
    """Build an Ethernet frame. dst/src are 'aa:bb:..' strings."""
    return mac_bytes(dst) + mac_bytes(src) + ethertype.to_bytes(2, "big") + payload


class Frame:
    """One captured frame. `ethertype` and `payload` look past an 802.1Q tag."""

    def __init__(self, rec):
        raw = bytes.fromhex(rec["raw"])
        self.raw = raw
        self.t = rec.get("t", 0.0)
        self.pkttype = rec.get("pkttype")   # host | broadcast | multicast | otherhost | outgoing
        self.vlan = rec.get("vlan")         # VLAN id from skb metadata or an in-band tag
        self.dst = mac_str(raw[0:6])
        self.src = mac_str(raw[6:12])
        self.ethertype = int.from_bytes(raw[12:14], "big")
        off = 14
        if self.ethertype in (0x8100, 0x88A8) and len(raw) >= 18:
            self.vlan = int.from_bytes(raw[14:16], "big") & 0x0FFF
            self.ethertype = int.from_bytes(raw[16:18], "big")
            off = 18
        self.payload = raw[off:]

    def __repr__(self):
        v = f" vlan {self.vlan}" if self.vlan is not None else ""
        return f"<{self.pkttype} {self.src} > {self.dst} 0x{self.ethertype:04x}{v} len {len(self.raw)}>"


def csum16(data):
    """The Internet checksum (RFC 1071) of `data`. Over a header or message
    that already contains a correct checksum the result is 0."""
    if len(data) % 2:
        data += b"\0"
    s = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class IPv4:
    """The IPv4 packet inside a Frame. Use ipv4(frame), which returns None for
    anything that is not IPv4."""

    def __init__(self, frame):
        p = frame.payload
        self.frame = frame
        self.ihl = (p[0] & 0x0F) * 4
        self.tos = p[1]
        self.total_len = int.from_bytes(p[2:4], "big")
        self.id = int.from_bytes(p[4:6], "big")
        flags = int.from_bytes(p[6:8], "big")
        self.df = bool(flags & 0x4000)
        self.mf = bool(flags & 0x2000)
        self.frag_off = (flags & 0x1FFF) * 8        # in bytes
        self.ttl = p[8]
        self.proto = p[9]
        self.src = ".".join(str(b) for b in p[12:16])
        self.dst = ".".join(str(b) for b in p[16:20])
        self.header_ok = csum16(p[:self.ihl]) == 0
        self.payload = p[self.ihl:self.total_len]

    @property
    def fragment(self):
        return self.mf or self.frag_off > 0

    def __repr__(self):
        fl = ("DF " if self.df else "") + ("MF " if self.mf else "")
        return (f"<ip {self.src} > {self.dst} proto {self.proto} ttl {self.ttl} "
                f"len {self.total_len} {fl}off {self.frag_off}>")


def ipv4(frame):
    if frame.ethertype != 0x0800 or len(frame.payload) < 20 or frame.payload[0] >> 4 != 4:
        return None
    return IPv4(frame)


class _Raw:
    """Stands in for a Frame when a packet is found inside another one."""
    ethertype, pkttype, vlan = 0x0800, None, None

    def __init__(self, payload):
        self.payload = payload


def inner_packet(data):
    """Wrap raw bytes that should be an IPv4 packet (what a layer-3 tunnel
    carries) so that the parsers accept them: ipv4(inner_packet(x)),
    icmp(...), udp(...), tcp(...). None if it is not IPv4."""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    return _Raw(bytes(data))


def inner_frame(data):
    """Parse raw bytes as an Ethernet frame: what a layer-2 tunnel carries."""
    return Frame({"raw": bytes(data).hex()}) if len(data) >= 14 else None


class ICMP:
    """The ICMP message in an unfragmented IPv4 packet. Use icmp(frame)."""

    def __init__(self, ip):
        m = ip.payload
        self.ip = ip
        self.type, self.code = m[0], m[1]
        self.checksum_ok = csum16(m) == 0
        self.id = int.from_bytes(m[4:6], "big")     # echo request/reply only
        self.seq = int.from_bytes(m[6:8], "big")
        self.mtu = self.seq                         # "fragmentation needed" (type 3 code 4)
        self.body = m[8:]

    def __repr__(self):
        return f"<icmp type {self.type} code {self.code} {self.ip.src} > {self.ip.dst}>"


def icmp(frame):
    ip = ipv4(frame)
    if not ip or ip.proto != 1 or ip.frag_off or len(ip.payload) < 8:
        return None
    return ICMP(ip)


def _pseudo(ip, proto, segment):
    """The pseudo-header UDP and TCP checksums cover, followed by the segment."""
    addrs = bytes(int(x) for x in (ip.src + "." + ip.dst).split("."))
    return addrs + bytes([0, proto]) + len(segment).to_bytes(2, "big") + segment


class UDP:
    """The UDP datagram in an unfragmented IPv4 packet. Use udp(frame).

    checksum_ok is only meaningful for packets a program built itself: the
    kernel leaves the checksum of what it sends over veth to "the hardware"
    (lab 1.3), so kernel-built datagrams look wrong in a capture.
    """

    def __init__(self, ip):
        u = ip.payload
        self.ip = ip
        self.sport, self.dport, self.length, self.checksum = (
            int.from_bytes(u[i:i + 2], "big") for i in (0, 2, 4, 6))
        self.data = u[8:self.length]
        self.checksum_ok = self.checksum != 0 and csum16(_pseudo(ip, 17, u[:self.length])) == 0

    def __repr__(self):
        return f"<udp {self.ip.src}:{self.sport} > {self.ip.dst}:{self.dport} len {len(self.data)}>"


def udp(frame):
    ip = ipv4(frame)
    if not ip or ip.proto != 17 or ip.frag_off or len(ip.payload) < 8:
        return None
    return UDP(ip)


class TCP:
    """The TCP segment in an unfragmented IPv4 packet. Use tcp(frame).

    `options` holds what was found: mss, wscale, sack_perm, ts (val, ecr) and
    sack (a list of (left, right) edges). See UDP about checksum_ok.
    """

    FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32

    def __init__(self, ip):
        t = ip.payload
        self.ip = ip
        self.sport = int.from_bytes(t[0:2], "big")
        self.dport = int.from_bytes(t[2:4], "big")
        self.seq = int.from_bytes(t[4:8], "big")
        self.ack = int.from_bytes(t[8:12], "big")
        self.doff = (t[12] >> 4) * 4
        self.flags = t[13]
        self.window = int.from_bytes(t[14:16], "big")
        self.checksum_ok = csum16(_pseudo(ip, 6, t)) == 0
        self.data = t[self.doff:]
        self.options = {}
        o, end = 20, min(self.doff, len(t))
        while o < end:
            kind = t[o]
            if kind == 0:
                break
            if kind == 1:
                o += 1
                continue
            if o + 1 >= end or t[o + 1] < 2:
                break
            val = t[o + 2:o + t[o + 1]]
            if kind == 2 and len(val) == 2:
                self.options["mss"] = int.from_bytes(val, "big")
            elif kind == 3 and len(val) == 1:
                self.options["wscale"] = val[0]
            elif kind == 4:
                self.options["sack_perm"] = True
            elif kind == 5:
                self.options["sack"] = [(int.from_bytes(val[i:i + 4], "big"),
                                         int.from_bytes(val[i + 4:i + 8], "big"))
                                        for i in range(0, len(val) - 7, 8)]
            elif kind == 8 and len(val) == 8:
                self.options["ts"] = (int.from_bytes(val[:4], "big"), int.from_bytes(val[4:], "big"))
            o += t[o + 1]

    def has(self, *flags):
        """True if exactly these flags (of FIN SYN RST ACK) are set: has(TCP.SYN, TCP.ACK)."""
        return self.flags & 0x17 == sum(flags)

    def __repr__(self):
        names = "".join(n for bit, n in ((2, "S"), (1, "F"), (4, "R"), (8, "P"), (16, ".")) if self.flags & bit)
        return (f"<tcp {self.ip.src}:{self.sport} > {self.ip.dst}:{self.dport} [{names}] "
                f"seq {self.seq} ack {self.ack} win {self.window} len {len(self.data)}>")


def tcp(frame):
    ip = ipv4(frame)
    if not ip or ip.proto != 6 or ip.frag_off or len(ip.payload) < 20:
        return None
    return TCP(ip)


class IGMP:
    """An IGMP message. Use igmp(frame).

    type: 0x11 query, 0x12 v1 report, 0x16 v2 report, 0x17 v2 leave, 0x22 v3 report.
    `group` is the group field of a query, v1/v2 report or leave. `records` is
    the list of (record type, group, [sources]) in a v3 report; record types
    1-6 are MODE_IS_INCLUDE, MODE_IS_EXCLUDE, CHANGE_TO_INCLUDE,
    CHANGE_TO_EXCLUDE, ALLOW_NEW_SOURCES, BLOCK_OLD_SOURCES.
    """

    def __init__(self, ip):
        m = ip.payload
        self.ip = ip
        self.type = m[0]
        self.checksum_ok = csum16(m) == 0
        self.group, self.records = None, []
        quad = lambda b: ".".join(str(x) for x in b)
        if self.type == 0x22:
            o = 8
            for _ in range(int.from_bytes(m[6:8], "big")):
                if o + 8 > len(m):
                    break
                rtype, aux, nsrc = m[o], m[o + 1], int.from_bytes(m[o + 2:o + 4], "big")
                srcs = [quad(m[o + 8 + 4 * i:o + 12 + 4 * i]) for i in range(nsrc)]
                self.records.append((rtype, quad(m[o + 4:o + 8]), srcs))
                o += 8 + 4 * nsrc + 4 * aux
        else:
            self.group = quad(m[4:8])

    def joins(self, group):
        """True if this message reports membership of `group`."""
        if self.type in (0x12, 0x16):
            return self.group == group
        return any(g == group and (rt in (2, 4) or (rt in (1, 5) and srcs))
                   for rt, g, srcs in self.records)

    def leaves(self, group):
        if self.type == 0x17:
            return self.group == group
        return any(g == group and rt == 3 and not srcs
                   for rt, g, srcs in self.records)

    def __repr__(self):
        return f"<igmp type 0x{self.type:02x} {self.group or self.records} {self.ip.src} > {self.ip.dst}>"


def igmp(frame):
    ip = ipv4(frame)
    if not ip or ip.proto != 2 or len(ip.payload) < 8:
        return None
    return IGMP(ip)


def capture(node, ifname, during=None, settle=0.4, max_seconds=15):
    """Sniff `ifname` inside `node` while `during()` runs; return a list of Frames.

    Includes frames the node itself transmits (pkttype 'outgoing').
    """
    p = node.popen([sys.executable, "-u", HERE / "sniff.py", ifname, max_seconds],
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    lines = []
    # Read while the sniffer runs. A pipe holds 64 KiB: left unread during a
    # large transfer it fills up, the sniffer blocks in write() and loses
    # frames, and SIGTERM then cuts its last line in half.
    reader = threading.Thread(target=lambda: lines.extend(p.stdout), daemon=True)
    try:
        first = p.stdout.readline().strip()
        if first != "READY":
            raise LabError(f"cannot capture on {node.name}:{ifname}: {first or 'sniffer did not start'}")
        reader.start()
        if during:
            during()
        time.sleep(settle)
    finally:
        p.terminate()
        if reader.is_alive():
            reader.join(5)
        p.wait()
    frames = []
    for line in lines:
        if line.startswith("{"):
            try:
                frames.append(Frame(json.loads(line)))
            except ValueError:      # a line the sniffer was killed in the middle of
                pass
    return frames


def inject(node, ifname, *frames):
    """Transmit raw frames (bytes) from `ifname` inside `node`."""
    r = node.run([sys.executable, HERE / "inject.py", ifname] + [f.hex() for f in frames])
    if not r.ok:
        raise LabError(f"cannot inject on {node.name}:{ifname}: {r.err.strip()}")


def tcp_probe(node, host, port, timeout=2.0, sport=0):
    """One TCP connection attempt from `node` (lib/netlab/probe.py). Returns
    (outcome, text): outcome is open | refused | unreachable | timeout, and
    text is the first line the service sent ("hello from <name>" for tcpsvc)."""
    r = node.run([sys.executable, HERE / "probe.py", "tcp", host, port, timeout, sport],
                 timeout=timeout + 5)
    outcome, _, text = r.out.strip().partition(" ")
    return outcome or "error", text


def udp_probe(node, host, port, text="ping", timeout=1.5, sport=0):
    """One datagram from `node`, waiting for one answer. Returns (outcome,
    source address of the answer, its text); outcome is reply | refused |
    unreachable | timeout."""
    r = node.run([sys.executable, HERE / "probe.py", "udp", host, port, text, timeout, sport],
                 timeout=timeout + 5)
    parts = r.out.strip().split(" ", 2) + ["", ""]
    return parts[0] or "error", parts[1], parts[2]


def wg(node, *args, input=None):
    """Run lib/netlab/wg.py (a subset of wg(8): genkey, pubkey, set, show)
    inside `node`. Returns its stdout, stripped; raises LabError if it fails.
    Labs use it to build WireGuard devices without needing wireguard-tools."""
    r = node.run([sys.executable, HERE / "wg.py"] + [str(a) for a in args], input=input)
    if not r.ok:
        raise LabError(f"wg {' '.join(map(str, args[:2]))} in {node.name}: {(r.err or r.out).strip()}")
    return r.out.strip()


def wg_keypair(node):
    """A new (private, public) key pair, base64."""
    private = wg(node, "genkey")
    return private, wg(node, "pubkey", input=private)


def wg_show(node, dev):
    """The state of a WireGuard device: {"public_key", "listen_port", "fwmark",
    "peers": {public key: {"endpoint", "allowed_ips", "handshake", "rx", "tx",
    "keepalive"}}}, or None if `dev` is not a WireGuard device. `handshake` is
    the time of the latest one in seconds since the epoch, 0 for never."""
    r = node.run([sys.executable, HERE / "wg.py", "show", dev, "dump"])
    lines = [l.split("\t") for l in r.out.splitlines()]
    if not r.ok or not lines or len(lines[0]) < 4:
        return None
    dev_ = lines[0]
    out = {"public_key": dev_[1], "listen_port": int(dev_[2]),
           "fwmark": 0 if dev_[3] == "off" else int(dev_[3], 0), "peers": {}}
    for p in lines[1:]:
        if len(p) >= 8:
            out["peers"][p[0]] = {
                "endpoint": None if p[2] == "(none)" else p[2],
                "allowed_ips": [] if p[3] == "(none)" else p[3].split(","),
                "handshake": int(p[4]), "rx": int(p[5]), "tx": int(p[6]),
                "keepalive": 0 if p[7] == "off" else int(p[7])}
    return out


def start_service(node, name, greet=None, **conf):
    """Run lib/netlab/tcpsvc.py inside `node` with the given settings (bind,
    port, backlog, mode). It greets clients with "hello from <greet>" (default:
    its name). Returns the path of its config file, which the service re-reads
    on SIGHUP."""
    from .core import STATE_DIR
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / f"{node.name}-{name}.conf"
    path.write_text("".join(f"{k} = {v}" + chr(10) for k, v in dict(name=greet or name, **conf).items()))
    node.spawn([sys.executable, HERE / "tcpsvc.py", "serve", path], name=name)
    # Return only once the service has printed its first line: by then it has
    # installed its SIGHUP handler, so a reload sent straight away is not fatal.
    log = STATE_DIR / f"{node.name}-{name}.log"
    wait_for(lambda: log.exists() and log.stat().st_size > 0, timeout=5, interval=0.05)
    return path


@contextmanager
def running(node, argv, startup=0.5):
    """Run a learner's program inside `node` for the duration of a with-block.

        with running(sw, [binary, "p1", "p2"]) as p:
            ...probe the network...
        p.output        # everything it printed (stdout + stderr)
        p.early_exit    # True if it had already exited when the block started
    """
    log = tempfile.TemporaryFile(mode="w+")
    p = node.popen(argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    time.sleep(startup)
    p.early_exit = p.poll() is not None
    p.output = ""
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(2)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        log.seek(0)
        p.output = log.read()
        log.close()
