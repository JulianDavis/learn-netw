"""Core plumbing: run commands, build topologies from namespaces, persist lab state.

Everything a lab creates lives inside network namespaces, so tearing a lab down
is just deleting those namespaces. Nothing here touches the root namespace's
interfaces or routes.
"""
import importlib.util
import ipaddress
import json
import os
import random
import re
import shlex
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LABS = REPO / "labs"
SOLUTIONS = REPO / "solutions"
STATE_DIR = Path("/run/netlab")
STATE_FILE = STATE_DIR / "state.json"
PROGRESS_FILE = REPO / ".netlab" / "progress.json"
NETNS_DIR = Path("/run/netns")
ETC_NETNS = Path("/etc/netns")     # per-namespace /etc files, see Node.etc()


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
        self.forward = False  # routes between its interfaces (known while building)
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

    def spawn(self, argv, name=None):
        """Start a daemon inside this namespace and leave it running.

        It is detached from the terminal and killed by `netlab down`, which
        kills every process still inside a lab namespace. Output goes to
        /run/netlab/<node>-<name>.log.
        """
        argv = [str(a) for a in argv]
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        log = STATE_DIR / f"{self.name}-{name or Path(argv[0]).name}.log"
        with open(log, "w") as out:
            return self.popen(argv, stdout=out, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, start_new_session=True)

    def etc(self, name, text):
        """Give this node its own /etc/<name> (resolv.conf, hosts, ...).

        `ip netns exec` mounts every file in /etc/netns/<node>/ over the file
        of the same name in /etc, for the commands it starts. The directory is
        on the host, not in the namespace; `netlab down` removes it.
        """
        d = ETC_NETNS / self.name
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text)
        return d / name

    def sysctl(self, key, value=None):
        if value is None:
            r = self.run(["sysctl", "-n", key])
            return r.out.strip() if r.ok else None
        return self.must(["sysctl", "-qw", f"{key}={value}"])

    def routes(self, *args):
        """`ip -j route show <args>` as a list of dicts. `routes("table", "all")`, etc."""
        r = self.run(["ip", "-j", "route", "show"] + list(args))
        try:
            return json.loads(r.out) if r.ok and r.out.strip() else []
        except ValueError:
            return []

    def route_get(self, dst, *args):
        """The kernel's forwarding decision for `dst` (`ip -j route get`) as a dict,
        or None when the lookup fails (no route, blackhole, unreachable...)."""
        r = self.run(["ip", "-j", "route", "get", dst] + list(args))
        try:
            return json.loads(r.out)[0] if r.ok else None
        except (ValueError, IndexError):
            return None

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
        """Neighbour table: list of dicts with dst, dev, lladdr and state.
        `state` is a list of lowercase names, e.g. ["permanent"] (ip prints them uppercase)."""
        r = self.run(["ip", "-j", "neigh", "show"])
        try:
            entries = json.loads(r.out) if r.ok else []
        except ValueError:
            return []
        for e in entries:
            e["state"] = [s.lower() for s in e.get("state") or []]
        return entries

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
        self._links = []    # (node, ifname, ip) pairs per link; only known while building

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
        # A new namespace copies the root namespace's IPv4 conf/{all,default}
        # values, and distributions differ on rp_filter. Start every node from the
        # kernel default (off) so a lab behaves the same on any machine; a lab
        # about rp_filter turns it on itself.
        n.sysctl("net.ipv4.conf.all.rp_filter", 0)
        n.sysctl("net.ipv4.conf.default.rp_filter", 0)
        n.must("ip link set lo up")
        if forward:
            n.forward = True
            n.sysctl("net.ipv4.ip_forward", 1)
            if ipv6:
                n.sysctl("net.ipv6.conf.all.forwarding", 1)
        return n

    def router(self, name, ipv6=False):
        """A namespace that forwards packets between its interfaces."""
        return self.node(name, forward=True, ipv6=ipv6)

    def choose(self, key, options):
        """Pick one of `options` at random and remember it in net.data[key].

        For break/fix labs: the fault is chosen when the lab is built, so the
        same lab is not the same puzzle twice, and the choice survives into
        `netlab check`."""
        self.data[key] = random.choice(list(options))
        return self.data[key]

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
        self._links.append(((a, a_if, a_ip), (b, b_if, b_ip)))
        return a_if, b_if

    def chain(self, names, subnets, routed=True):
        """Connect nodes in a line: names[i] -- subnets[i] -- names[i+1].

        Nodes that do not exist yet are created: the two ends as hosts, the
        ones in between as routers. On each link the left node takes the first
        host address of the subnet and the right node the second, except that a
        router facing an end host always takes the first (so the gateway is .1).
        With routed=True, static routes are installed everywhere (see autoroute).
        Returns the list of nodes.
        """
        if len(subnets) != len(names) - 1:
            raise LabError("chain: need exactly one subnet per link")
        nodes = []
        for i, name in enumerate(names):
            end = i in (0, len(names) - 1)
            nodes.append(self.nodes.get(name) or (self.node(name) if end else self.router(name)))
        for i, subnet in enumerate(subnets):
            net4 = ipaddress.ip_network(subnet)
            first, second = (f"{h}/{net4.prefixlen}" for h in list(net4.hosts())[:2])
            if i == 0 and len(names) > 2:       # host on the left, its router on the right
                first, second = second, first
            self.link(nodes[i], nodes[i + 1], a_ip=first, b_ip=second)
        if routed:
            self.autoroute()
        return nodes

    def site(self, router, host, lan, wan, core="core"):
        """A site behind a core router: host -- router -- core.

        The router's first interface faces the host (router .1, host .2 of
        `lan`), its second faces the core (router .1 of `wan`, the core the
        last host address). The host's default route points to the router and
        the router's to the core. The core gets no route to `lan`: it is
        somebody else's network, and getting from one site's LAN to another's
        across it is what the tunnel and VPN labs are about.
        Returns (router, host).
        """
        r = self.nodes.get(router) or self.router(router)
        c = self.nodes.get(core) or self.router(core)
        h = self.node(host)
        lan4, wan4 = ipaddress.ip_network(lan), ipaddress.ip_network(wan)
        gw, hip = list(lan4.hosts())[:2]
        rip, cip = next(wan4.hosts()), wan4.broadcast_address - 1
        self.link(r, h, a_ip=f"{gw}/{lan4.prefixlen}", b_ip=f"{hip}/{lan4.prefixlen}")
        self.link(r, c, a_ip=f"{rip}/{wan4.prefixlen}", b_ip=f"{cip}/{wan4.prefixlen}")
        h.must(f"ip route add default via {gw}")
        r.must(f"ip route replace default via {cip}")
        return r, h

    def autoroute(self):
        """Install IPv4 static routes so every node can reach every subnet.

        Works from the addresses given to link() and lan() so far: nodes with an
        address in the same subnet are neighbours. A host with exactly one
        neighbouring router gets a default route through it; every other node
        gets one route per remote subnet, along the path with the fewest
        routers. For labs where routing is the scenery rather than the exercise.
        """
        members = {}    # subnet -> [(node name, its address there)]
        for link in self._links:
            for node, _, ip in link:
                if ip and ":" not in ip:
                    iface = ipaddress.ip_interface(ip)
                    members.setdefault(iface.network, []).append((node.name, str(iface.ip)))
        adj = {}        # node name -> [(neighbour name, neighbour's address)]
        for mem in members.values():
            for a, _ in mem:
                adj.setdefault(a, []).extend((b, b_ip) for b, b_ip in mem if b != a)
        for name, nbrs in adj.items():
            node = self.nodes[name]
            gateways = [ip for nbr, ip in nbrs if self.nodes[nbr].forward]
            if not node.forward and len(gateways) == 1:
                node.must(["ip", "route", "replace", "default", "via", gateways[0]])
                continue
            # Breadth-first search outwards through routers only, remembering the
            # first hop of the path to each node.
            first_hop, queue = {name: None}, [name]
            while queue:
                cur = queue.pop(0)
                if cur != name and not self.nodes[cur].forward:
                    continue
                for nbr, ip in adj[cur]:
                    if nbr not in first_hop:
                        first_hop[nbr] = first_hop[cur] or ip
                        queue.append(nbr)
            for subnet, mem in members.items():
                if any(m == name for m, _ in mem):
                    continue
                via = next((first_hop[m] for m, _ in mem if first_hop.get(m)), None)
                if via:
                    node.must(["ip", "route", "replace", str(subnet), "via", via])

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
        side is p1, p2, ... A name that already exists (a router, say) is plugged
        in with its next free interface instead of being created. Pass
        bridge=None to leave the ports unbridged (for labs where the learner
        builds the bridge or runs their own switch).
        Returns (switch_node, [host_nodes]).
        """
        sw = self.nodes.get(sw_name) or self.node(sw_name, ipv6=ipv6)
        ports, made = [], []
        for hname, ip in hosts.items():
            h = self.nodes.get(hname) or self.node(hname, ipv6=ipv6)
            port = f"p{sw._nif + 1}"
            self.link(h, sw, b_if=port, a_ip=ip,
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
            shutil.rmtree(ETC_NETNS / name, ignore_errors=True)     # files made with Node.etc()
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
