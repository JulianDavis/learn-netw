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


def capture(node, ifname, during=None, settle=0.4, max_seconds=15):
    """Sniff `ifname` inside `node` while `during()` runs; return a list of Frames.

    Includes frames the node itself transmits (pkttype 'outgoing').
    """
    p = node.popen([sys.executable, "-u", HERE / "sniff.py", ifname, max_seconds],
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        first = p.stdout.readline().strip()
        if first != "READY":
            raise LabError(f"cannot capture on {node.name}:{ifname}: {first or 'sniffer did not start'}")
        if during:
            during()
        time.sleep(settle)
    finally:
        p.terminate()
    out = p.stdout.read()
    p.wait()
    return [Frame(json.loads(line)) for line in out.splitlines() if line.startswith("{")]


def inject(node, ifname, *frames):
    """Transmit raw frames (bytes) from `ifname` inside `node`."""
    r = node.run([sys.executable, HERE / "inject.py", ifname] + [f.hex() for f in frames])
    if not r.ok:
        raise LabError(f"cannot inject on {node.name}:{ifname}: {r.err.strip()}")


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
