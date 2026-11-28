"""Core plumbing: run commands, build topologies from namespaces, persist lab state.

Everything a lab creates lives inside network namespaces, so tearing a lab down
is just deleting those namespaces. Nothing here touches the root namespace's
interfaces or routes.
"""
import importlib.util
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LABS = REPO / "labs"
SOLUTIONS = REPO / "solutions"
STATE_DIR = Path("/run/netlab")
STATE_FILE = STATE_DIR / "state.json"
PROGRESS_FILE = REPO / ".netlab" / "progress.json"
NETNS_DIR = Path("/run/netns")


class LabError(Exception):
    """A lab could not be built or inspected. The message is shown to the user."""


class Result:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def ok(self):
        return self.rc == 0

    def __bool__(self):
        return self.ok

    def __repr__(self):
        return f"Result(rc={self.rc}, out={self.out!r}, err={self.err!r})"


def sh(cmd, ns=None, timeout=15, input=None, cwd=None):
    """Run a command (string or argv list), optionally inside namespace `ns`."""
    argv = shlex.split(cmd) if isinstance(cmd, str) else [str(x) for x in cmd]
    if ns:
        argv = ["ip", "netns", "exec", ns] + argv
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           input=input, cwd=cwd)
    except subprocess.TimeoutExpired:
        return Result(124, "", f"timed out after {timeout}s: {' '.join(argv)}")
    except FileNotFoundError:
        return Result(127, "", f"{argv[0]}: command not found")
    return Result(p.returncode, p.stdout, p.stderr)


def must(cmd, ns=None, **kw):
    r = sh(cmd, ns=ns, **kw)
    if not r.ok:
        where = f"[{ns}] " if ns else ""
        text = cmd if isinstance(cmd, str) else " ".join(str(x) for x in cmd)
        raise LabError(f"{where}{text}: {(r.err or r.out).strip()}")
    return r


class Node:
    """One network namespace. Hosts, switches and routers are all just Nodes."""

    def __init__(self, name, idx=0):
        self.name = name
        self.idx = idx      # creation order, used for readable MAC addresses
        self._nif = 0       # interfaces created so far
        self._macs = set()  # MACs assigned so far

    def exists(self):
        return (NETNS_DIR / self.name).exists()

    def run(self, cmd, **kw):
        return sh(cmd, ns=self.name, **kw)

    def must(self, cmd, **kw):
        return must(cmd, ns=self.name, **kw)

    def popen(self, argv, **kw):
        """Start a long-running process inside this namespace."""
        return subprocess.Popen(["ip", "netns", "exec", self.name] + [str(a) for a in argv], **kw)

    def sysctl(self, key, value=None):
        if value is None:
            r = self.run(["sysctl", "-n", key])
            return r.out.strip() if r.ok else None
        return self.must(["sysctl", "-qw", f"{key}={value}"])

    # --- inspection helpers (all return plain data parsed from `ip -j`) ---

    def link(self, ifname):
        """`ip -d link show` for one interface as a dict, or None if it does not exist."""
        r = self.run(["ip", "-j", "-d", "link", "show", "dev", ifname])
        try:
            return json.loads(r.out)[0] if r.ok else None
        except (ValueError, IndexError):
            return None

    def links(self):
        r = self.run(["ip", "-j", "-d", "link", "show"])
        try:
            return json.loads(r.out) if r.ok else []
        except ValueError:
            return []

    def mac(self, ifname):
        info = self.link(ifname)
        return info.get("address") if info else None

    def addrs(self, ifname=None):
        """Addresses as 'a.b.c.d/len' strings (IPv4 and IPv6)."""
        argv = ["ip", "-j", "addr", "show"] + (["dev", ifname] if ifname else [])
        r = self.run(argv)
        try:
            data = json.loads(r.out) if r.ok else []
        except ValueError:
            data = []
        return [f"{a['local']}/{a['prefixlen']}" for i in data for a in i.get("addr_info", [])]

    def neigh(self):
        """Neighbour table: list of dicts with dst, dev, lladdr, state (a list)."""
        r = self.run(["ip", "-j", "neigh", "show"])
        try:
            return json.loads(r.out) if r.ok else []
        except ValueError:
            return []

    def next_if(self):
        return f"eth{self._nif}"

    def _claim_if(self):
        n = self._nif
        self._nif += 1
        return n


class Net:
    """The set of namespaces that make up one lab."""

    def __init__(self, lab_id, data=None):
        self.lab = lab_id
        self.nodes = {}
        self.adopted = []   # namespaces the learner creates; cleaned up on `down`
        self.data = data or {}  # per-run values a lab wants to remember for its checks

    def __getitem__(self, name):
        if name in self.nodes:
            return self.nodes[name]
        if name in self.adopted:
            return Node(name)
        raise LabError(f"lab has no node called {name!r}")

    # --- building blocks -------------------------------------------------

    def node(self, name, forward=False, ipv6=False):
        """Create a namespace. IPv6 is off by default to keep early captures quiet."""
        if name in self.nodes:
            raise LabError(f"node {name} defined twice")
        if (NETNS_DIR / name).exists():
            raise LabError(f"namespace {name!r} already exists; remove it with: sudo ip netns del {name}")
        must(["ip", "netns", "add", name])
        n = Node(name, idx=len(self.nodes) + 1)
        self.nodes[name] = n
        if not ipv6:
            n.sysctl("net.ipv6.conf.all.disable_ipv6", 1)
            n.sysctl("net.ipv6.conf.default.disable_ipv6", 1)
        n.must("ip link set lo up")
        if forward:
            n.sysctl("net.ipv4.ip_forward", 1)
        return n

    def adopt(self, name):
        """Register a namespace the learner is expected to create by hand."""
        if name not in self.adopted:
            self.adopted.append(name)
        return Node(name)

    def link(self, a, b, a_if=None, b_if=None, a_ip=None, b_ip=None,
             a_mac=None, b_mac=None, up=True):
        """Connect two nodes with a veth pair. Returns (a_ifname, b_ifname).

        Interface names default to eth0, eth1, ... per node. MACs default to
        02:00:00:00:<node>:<iface> so they are easy to recognise in captures.
        """
        ends = []
        for node, ifname, mac in ((a, a_if, a_mac), (b, b_if, b_mac)):
            n = k = node._claim_if()
            while not mac or mac in node._macs:   # never hand out a MAC twice on one node
                mac = f"02:00:00:00:{node.idx:02x}:{k:02x}"
                k += 1
            node._macs.add(mac)
            ends.append((node, ifname or f"eth{n}", mac))
        (a, a_if, a_mac), (b, b_if, b_mac) = ends
        must(["ip", "link", "add", a_if, "netns", a.name, "type", "veth",
              "peer", "name", b_if, "netns", b.name])
        for node, ifname, mac, ip in ((a, a_if, a_mac, a_ip), (b, b_if, b_mac, b_ip)):
            node.must(["ip", "link", "set", "dev", ifname, "address", mac])
            if ip:
                node.must(["ip", "addr", "add", ip, "dev", ifname])
            if up:
                node.must(["ip", "link", "set", "dev", ifname, "up"])
        return a_if, b_if

    def bridge(self, node, name="br0", ports=(), opts="", up=True):
        """Create a Linux bridge in `node` and enslave `ports`. `opts` is passed to
        `ip link add ... type bridge`, e.g. "stp_state 1 vlan_filtering 1"."""
        node.must(f"ip link add name {name} type bridge {opts}")
        for p in ports:
            node.must(f"ip link set dev {p} master {name}")
        if up:
            node.must(f"ip link set dev {name} up")
        return name

    def lan(self, sw_name, hosts, bridge="br0", ipv6=False):
        """A switch namespace with one host per port.

        hosts: {"h1": "10.0.0.1/24", "h2": None, ...}. Host side is eth0, switch
        side is p1, p2, ... Pass bridge=None to leave the ports unbridged (for
        labs where the learner builds the bridge or runs their own switch).
        Returns (switch_node, [host_nodes]).
        """
        sw = self.nodes.get(sw_name) or self.node(sw_name, ipv6=ipv6)
        ports, made = [], []
        for hname, ip in hosts.items():
            h = self.node(hname, ipv6=ipv6)
            port = f"p{sw._nif + 1}"
            self.link(h, sw, a_if="eth0", b_if=port, a_ip=ip,
                      b_mac=f"02:00:00:00:{sw.idx:02x}:{sw._nif + 1:02x}")
            ports.append(port)
            made.append(h)
        if bridge:
            if sw.link(bridge):
                for p in ports:
                    sw.must(f"ip link set dev {p} master {bridge}")
            else:
                self.bridge(sw, bridge, ports)
        return sw, made

    # --- persistence -----------------------------------------------------

    def save(self):
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        STATE_FILE.write_text(json.dumps({
            "lab": self.lab,
            "nodes": [{"name": n.name, "idx": n.idx} for n in self.nodes.values()],
            "adopted": self.adopted,
            "data": self.data,
        }, indent=1))

    @classmethod
    def load(cls):
        """The currently running lab, or None."""
        try:
            st = json.loads(STATE_FILE.read_text())
        except (OSError, ValueError):
            return None
        net = cls(st["lab"], st.get("data"))
        for n in st.get("nodes", []):
            net.nodes[n["name"]] = Node(n["name"], n.get("idx", 0))
        net.adopted = st.get("adopted", [])
        return net

    def destroy(self):
        for name in list(self.nodes) + list(self.adopted):
            if not (NETNS_DIR / name).exists():
                continue
            for pid in sh(["ip", "netns", "pids", name]).out.split():
                try:
                    os.kill(int(pid), 9)
                except (OSError, ValueError):
                    pass
            sh(["ip", "netns", "del", name])
        try:
            STATE_FILE.unlink()
        except OSError:
            pass


# --- lab discovery -------------------------------------------------------

def all_labs():
    """Lab ids like '02-switching/01-linux-bridge', in course order."""
    return sorted(p.parent.relative_to(LABS).as_posix() for p in LABS.glob("*/*/lab.py"))


def short_id(lab_id):
    mod, lab = lab_id.split("/")
    return f"{int(mod.split('-')[0])}.{int(lab.split('-')[0])}"


def resolve_lab(spec):
    """Accept a full id, a short id like '2.3', or any unique substring."""
    labs = all_labs()
    if spec in labs:
        return spec
    hits = [l for l in labs if short_id(l) == spec] or [l for l in labs if spec in l]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise LabError(f"no lab matches {spec!r}; see: netlab list")
    raise LabError(f"{spec!r} is ambiguous: " + ", ".join(short_id(h) + " " + h for h in hits))


def lab_title(lab_id):
    try:
        m = re.search(r'^TITLE\s*=\s*["\'](.+)["\']\s*$', (LABS / lab_id / "lab.py").read_text(encoding="utf-8"), re.M)
    except OSError:
        m = None
    return m.group(1) if m else ""


def load_lab(lab_id):
    path = LABS / lab_id / "lab.py"
    spec = importlib.util.spec_from_file_location("lab_" + re.sub(r"\W", "_", lab_id), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- progress ------------------------------------------------------------

def load_progress():
    try:
        p = json.loads(PROGRESS_FILE.read_text())
    except (OSError, ValueError):
        p = {}
    p.setdefault("done", {})
    p.setdefault("answers", {})
    return p


def save_progress(p):
    PROGRESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    PROGRESS_FILE.write_text(json.dumps(p, indent=1))
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and hasattr(os, "chown"):   # keep the file owned by the real user
        for path in (PROGRESS_FILE.parent, PROGRESS_FILE):
            try:
                os.chown(path, int(uid), int(gid))
            except OSError:
                pass
