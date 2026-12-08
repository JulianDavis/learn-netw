import ipaddress
import json
import sys

from netlab.checks import HERE, capture, ipv4, ping, start_service, tcp_probe, udp, wait_for, wg, wg_keypair

TITLE = "Full tunnel, split tunnel, and what leaks past a VPN"
REQUIRES = ["ip", "nft", "wg", "tcpdump"]

LAN = ipaddress.ip_network("192.168.7.0/24")
C, GW = "192.168.7.2", "192.168.7.1"                # the laptop and its home router
C6, GW6 = "2001:db8:7::2", "2001:db8:7::1"
HOME = "192.0.2.2"                                  # the home's public address (gw masquerades)
VPN = "198.51.100.1"                                # the VPN server's public address
WEB, WEB6 = "203.0.113.80", "2001:db8:80::80"       # a public web server
TC, TV = "10.12.40.2", "10.12.40.1"                 # inside the VPN: c and the server
CORP, CORP_DNS = "10.12.41.2", "10.12.41.53"        # behind the VPN server
PORT, HTTP = 51820, 80
WWW, INTRANET = "www.example.net", "intranet.corp.example"
DNS = HERE / "dns.py"
PROBE = HERE / "probe.py"


def build(net):
    c = net.node("c", ipv6=True)
    gw, inet = net.router("gw", ipv6=True), net.router("inet", ipv6=True)
    vpn, corp, web = net.router("vpn"), net.node("corp"), net.node("web", ipv6=True)
    net.link(gw, c, a_ip=f"{GW}/24", b_ip=f"{C}/24")                    # gw eth0 -- c eth0
    net.link(gw, inet, a_ip=f"{HOME}/24", b_ip="192.0.2.254/24")        # gw eth1 -- inet eth0
    net.link(vpn, inet, a_ip=f"{VPN}/24", b_ip="198.51.100.254/24")     # vpn eth0 -- inet eth1
    net.link(web, inet, a_ip=f"{WEB}/24", b_ip="203.0.113.254/24")      # web eth0 -- inet eth2
    net.link(vpn, corp, a_ip="10.12.41.1/24", b_ip=f"{CORP}/24")        # vpn eth1 -- corp eth0
    corp.must(f"ip addr add {CORP_DNS}/24 dev eth0")
    for node, gateway in ((c, GW), (gw, "192.0.2.254"), (vpn, "198.51.100.254"), (web, "203.0.113.254"),
                          (corp, "10.12.41.1")):
        node.must(f"ip route add default via {gateway}")

    # IPv6: the home has it natively, the VPN knows nothing about it.
    for node, dev, addr in ((c, "eth0", C6), (gw, "eth0", GW6), (gw, "eth1", "2001:db8:f::2"),
                            (inet, "eth0", "2001:db8:f::1"), (web, "eth0", WEB6), (inet, "eth2", "2001:db8:80::1")):
        node.must(f"ip -6 addr add {addr}/64 dev {dev} nodad")
    c.must(f"ip -6 route add default via {GW6}")
    gw.must("ip -6 route add default via 2001:db8:f::1")
    web.must("ip -6 route add default via 2001:db8:80::1")
    inet.must("ip -6 route add 2001:db8:7::/64 via 2001:db8:f::2")

    # Private addresses do not cross the internet: both edges translate.
    for node, match, dev in ((gw, "", "eth1"), (vpn, "ip saddr 10.12.40.0/24 ", "eth0")):
        node.must(["nft", "-f", "-"], input=f"""
            table ip nat {{
                chain postrouting {{
                    type nat hook postrouting priority srcnat;
                    {match}oifname "{dev}" masquerade
                }}
            }}""")

    # Services. web tells every client which address it sees it coming from.
    start_service(web, "web", bind="::", port=HTTP, mode="close", greeting="you are {peer}")
    start_service(corp, "intranet", greet="intranet", bind=CORP, port=HTTP, mode="close")
    gw.spawn([sys.executable, DNS, "serve", GW, f"{WWW}={WEB}"], name="dns")
    corp.spawn([sys.executable, DNS, "serve", CORP_DNS, f"{WWW}={WEB}", f"{INTRANET}={CORP}"], name="dns")
    c.etc("resolv.conf", f"# the home router handed this out\nnameserver {GW}\n")

    # The VPN as the company set it up: a split tunnel for the company's networks.
    kc, kv = wg_keypair(c), wg_keypair(vpn)
    vpn.must("ip link add wg0 type wireguard")
    wg(vpn, "set", "wg0", "private-key", "/dev/stdin", "listen-port", PORT,
       "peer", kc[1], "allowed-ips", f"{TC}/32", input=kv[0])
    vpn.must(f"ip addr add {TV}/24 dev wg0")
    vpn.must("ip link set wg0 up")
    c.must("ip link add wg0 type wireguard")
    wg(c, "set", "wg0", "private-key", "/dev/stdin",
       "peer", kv[1], "endpoint", f"{VPN}:{PORT}", "allowed-ips", "10.12.40.0/24,10.12.41.0/24", input=kc[0])
    c.must(f"ip addr add {TC}/24 dev wg0")
    c.must("ip link set wg0 up")
    c.must("ip route add 10.12.41.0/24 dev wg0")
    # Hand the lab over only once IPv6 forwards end to end: the first packets
    # after the routers come up can be lost.
    wait_for(lambda: c.run(["ping", "-6", "-n", "-c", 1, "-W", 1, WEB6]).ok, timeout=10, interval=0.5)


def show(net):
    print(f"  c {C} -- {GW} gw {HOME} -- inet --+-- {VPN} vpn -- corp {CORP} (resolver: {CORP_DNS})")
    print(f"    {C6}                              +-- web {WEB}, {WEB6}")
    print(f"  c is a laptop at home. gw is the home router: it translates addresses, and its resolver ({GW})")
    print("  is what c uses. c has a working WireGuard split tunnel (wg0) to the company: only 10.12.x.x uses it.")
    print("  web answers every connection with the address it sees the client coming from:")
    print(f"    netlab sh c python3 {PROBE} tcp {WEB} {HTTP}        (and with {WEB6})")
    print(f"    netlab sh c python3 {DNS} query {INTRANET}")
    print("  to do, on c only:")
    print("    1. full tunnel: everything c sends to the internet goes through the VPN; c's own LAN stays direct")
    print(f"    2. name lookups go to the company's resolver, through the tunnel  (c's resolv.conf is "
          f"/etc/netns/c/resolv.conf)")
    print("    3. nothing reaches the internet over IPv6 outside the tunnel")
    print("    4. a kill switch: if wg0 goes down, c's traffic stops instead of going out unprotected")


def from_c(frames):
    """What gw received from c on the home LAN, sorted into kinds."""
    kinds = {"tunnel": [], "lan": [], "dns": [], "clear": [], "v6": []}
    for f in frames:
        if f.pkttype == "outgoing":
            continue
        if f.ethertype == 0x86DD and len(f.payload) >= 40:
            dst = ipaddress.ip_address(f.payload[24:40])
            if not (dst.is_link_local or dst.is_multicast):
                kinds["v6"].append(f"IPv6 to {dst}")
            continue
        ip = ipv4(f)
        if not ip:
            continue
        u = udp(f)
        if u and u.dport == 53:
            kinds["dns"].append(f"DNS query to {ip.dst}")
        elif u and (ip.dst, u.dport) == (VPN, PORT):
            kinds["tunnel"].append(u)
        elif ipaddress.ip_address(ip.dst) in LAN or ip.dst == "255.255.255.255":
            kinds["lan"].append(ip)
        else:
            kinds["clear"].append(ip)
    return kinds


def wg_routes(node):
    """Routes through wg0 that someone added (they vanish when the link goes down)."""
    found = []
    for fam in ("-4", "-6"):
        r = node.run(["ip", fam, "-j", "route", "show", "table", "all", "dev", "wg0"])
        try:
            routes = json.loads(r.out) if r.ok and r.out.strip() else []
        except ValueError:
            routes = []
        found += [(fam, rt) for rt in routes if rt.get("protocol") != "kernel"
                  and rt.get("type", "unicast") == "unicast"]
    return found


def restore(node, routes):
    node.run("ip link set wg0 up")
    for fam, rt in routes:
        argv = ["ip", fam, "route", "replace", rt["dst"], "dev", "wg0"]
        for key, word in (("table", "table"), ("metric", "metric"), ("prefsrc", "src"), ("scope", "scope"),
                          ("protocol", "proto")):
            if key in rt:
                argv += [word, rt[key]]
        node.run(argv)


def checks(net, c):
    cl, gw = net["c"], net["gw"]

    def watch(action):
        """action()'s result, and what left c towards its router meanwhile."""
        res = {}
        frames = capture(gw, "eth0", during=lambda: res.update(v=action()))
        return res["v"], from_c(frames)

    c.section("The company network")
    outcome, text = tcp_probe(cl, CORP, HTTP)
    c.expect(f"c still reaches the intranet server {CORP} through the VPN", outcome == "open" and "intranet" in text,
             f"probe: {outcome} {text}")

    c.section("1. Full tunnel")
    (outcome, text), seen = watch(lambda: tcp_probe(cl, WEB, HTTP))
    c.expect(f"c can connect to the web server {WEB}", outcome == "open", f"probe: {outcome} {text}\n"
             "if the tunnel itself stopped working: where do WireGuard's own packets to the endpoint go now?")
    c.expect(f"web sees the connection coming from the VPN server, {VPN}", text == f"you are {VPN}",
             f"web says: {text or '(nothing)'}   ({HOME} is the home's own address)")
    c.expect(f"on the home LAN that connection is only WireGuard packets to {VPN}:{PORT}",
             bool(seen["tunnel"]) and not seen["clear"], f"in the clear: {seen['clear'][:3]}")
    c.expect(f"c reaches its own LAN directly: it can ping {GW}", lambda: ping(cl, GW),
             "the printer next to the laptop should not be reached via the company")

    c.section("2. Name lookups")
    r, seen = watch(lambda: cl.run([sys.executable, DNS, "query", INTRANET]))
    c.expect(f"c resolves {INTRANET}, a name only the company's resolver knows", f"is {CORP}" in r.out,
             r.out.strip() or r.err.strip()[-200:])
    r2, seen2 = watch(lambda: cl.run([sys.executable, DNS, "query", WWW]))
    c.expect(f"and {WWW}", f"is {WEB}" in r2.out, r2.out.strip())
    leaks = seen["dns"] + seen2["dns"]
    c.expect("no DNS query is visible on the home LAN: the home router does not learn which names c looks up",
             not leaks, f"seen: {sorted(set(leaks))}")

    c.section("3. IPv6")
    (outcome6, text6), seen = watch(lambda: tcp_probe(cl, WEB6, HTTP))
    c.expect(f"a connection to the web server's IPv6 address {WEB6} does not get out past the VPN",
             outcome6 != "open" and not seen["v6"],
             f"probe: {outcome6} {text6}\non the home LAN: {sorted(set(seen['v6']))[:3]}\n"
             "the VPN carries IPv4 only; a browser prefers IPv6 when a site has both")

    c.section("4. Kill switch")
    routes = wg_routes(cl)
    cl.must("ip link set wg0 down")             # the tunnel interface fails
    try:
        def unprotected():
            return (tcp_probe(cl, WEB, HTTP, timeout=1.5), ping(cl, WEB),
                    cl.run([sys.executable, DNS, "query", WWW]).out.strip(), tcp_probe(cl, WEB6, HTTP, timeout=1.5))

        ((outcome, text), pinged, looked_up, (outcome6, _)), seen = watch(unprotected)
        leaked = [str(x) for x in seen["clear"][:3]] + sorted(set(seen["dns"] + seen["v6"]))
        c.expect("with wg0 down, c cannot reach the web server: not by TCP, not by ping, not over IPv6",
                 outcome != "open" and not pinged and outcome6 != "open",
                 f"tcp: {outcome} {text}; ping: {'answered' if pinged else 'no answer'}; IPv6: {outcome6}\n"
                 "when the interface goes down its routes go with it. Which route do the packets take then?")
        c.expect("and nothing leaves c for the internet in the clear, not even a DNS query", not leaked,
                 f"on the home LAN: {leaked}")
    finally:
        restore(cl, routes)
    c.expect("when wg0 comes back, so does the connection through the VPN",
             lambda: wait_for(lambda: tcp_probe(cl, WEB, HTTP)[1] == f"you are {VPN}", timeout=8, interval=0.5),
             "(netlab check put back the routes through wg0 that were there before it took the interface down)")

    c.section("Understanding")
    c.ask("You set AllowedIPs to 0.0.0.0/0 with `wg set`. Does that alone change "
          "the kernel's routing table (yes/no)?", "no")
    c.ask("A default route into wg0 would also catch WireGuard's own encrypted "
          "packets. What does wg-quick have WireGuard set on them so that a rule can exempt them?",
          ["fwmark", "mark", "a fwmark", "firewall mark"])
    c.ask("Which `ip rule` option makes a lookup in the main table ignore the "
          "default route there but still use the more specific routes?",
          ["suppress_prefixlength", "suppress_prefixlength 0"])
    c.ask("You take wg0 down with `ip link set wg0 down`. Are the routes through "
          "it still in the routing tables (yes/no)?", "no")
    c.ask("In the full tunnel, can the home router see which web servers c "
          "talks to (yes/no)?", "no")
    c.ask("Can it see that c uses a VPN, and how much data flows (yes/no)?", "yes")
    c.ask("The VPN carries only IPv4 and the laptop has a global IPv6 address. "
          "A site has both A and AAAA records. Which protocol does a browser try first (ipv4/ipv6)?", "ipv6")
    c.ask("In which netfilter hook does a rule have to sit to stop packets that "
          "c's own programs send (input/forward/output)?", "output")
