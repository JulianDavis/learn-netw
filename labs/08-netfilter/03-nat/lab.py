import sys

from netlab.checks import HERE, capture, ping, start_service, tcp, tcp_probe, udp_probe

TITLE = "NAT: masquerade, port forwarding, hairpin"
REQUIRES = ["ip", "nft", "tcpdump"]

H1, H2, WEB, GW_LAN = "192.168.8.11", "192.168.8.12", "192.168.8.80", "192.168.8.1"
GW_WAN, EXT, EXT2 = "203.0.113.1", "203.0.113.50", "203.0.113.51"
SVC, PUB, ECHO = 8080, 80, 7007


def build(net):
    net.router("gw")
    net.lan("sw1", {"h1": f"{H1}/24", "h2": f"{H2}/24", "web": f"{WEB}/24", "gw": f"{GW_LAN}/24"})
    net.lan("sw2", {"gw": f"{GW_WAN}/24", "ext": f"{EXT}/24", "ext2": f"{EXT2}/24"})
    # The inside uses gw as its default gateway. The outside knows nothing of
    # 192.168.8.0/24 and has no route to it: private addresses are not routed
    # on the Internet.
    for h in ("h1", "h2", "web"):
        net[h].must(f"ip route add default via {GW_LAN}")
    for node in ("ext", "web"):
        start_service(net[node], "web", greet=node, bind="0.0.0.0", port=SVC, backlog=64, mode="echo")
    net["ext"].spawn([sys.executable, HERE / "udpsvc.py", "echo", ECHO], name="udp-echo")


def show(net):
    print(f"  inside   192.168.8.0/24  h1 {H1}, h2 {H2}, web {WEB}, gw {GW_LAN} (gw's eth0)")
    print(f"  outside  203.0.113.0/24  gw {GW_WAN} (gw's eth1), ext {EXT}, ext2 {EXT2}")
    print("  the outside hosts have no route to 192.168.8.0/24")
    print(f"  services: ext tcp/{SVC} and udp/{ECHO} (echo); web tcp/{SVC}; each greets with its name")
    print(f"  probe:        netlab sh h1 python3 {HERE / 'probe.py'} tcp {EXT} {SVC}")
    print(f"  conntrack:    netlab sh gw conntrack -L    (or: netlab sh gw python3 {HERE / 'ct.py'} list)")


def syn_sources(node, during, port):
    """Source addresses of the SYNs for `port` that arrive at `node` while during() runs."""
    frames = capture(node, "eth0", during=during)
    return {t.ip.src for f in frames if f.pkttype != "outgoing" and (t := tcp(f))
            and t.has(t.SYN) and t.dport == port}


def checks(net, c):
    h1, h2, web, gw, ext, ext2 = (net[n] for n in ("h1", "h2", "web", "gw", "ext", "ext2"))
    res = {}

    c.section("Outbound: the inside shares gw's public address")
    seen = syn_sources(ext, lambda: res.update(out=tcp_probe(h1, EXT, SVC)), SVC)
    c.expect("h1 reaches the service on ext", res["out"] == ("open", "hello from ext"),
             f"probe says: {res['out'][0]}\next has no route back to 192.168.8.11. Which address could it answer?")
    c.expect(f"ext sees the connection coming from {GW_WAN}", seen == {GW_WAN},
             f"source addresses ext saw: {sorted(seen) or 'none'}")
    c.expect("h2 gets a datagram echoed by ext", lambda: udp_probe(h2, EXT, ECHO, "hi")[:2] == ("reply", EXT))
    c.expect("h1 can ping ext", lambda: ping(h1, EXT))

    c.section(f"Inbound: {GW_WAN} port {PUB} is forwarded to web")
    seen = syn_sources(web, lambda: res.update(fwd=tcp_probe(ext, GW_WAN, PUB)), SVC)
    c.expect(f"ext connects to {GW_WAN}:{PUB} and is greeted by web",
             res["fwd"] == ("open", "hello from web"), f"probe says: {' '.join(res['fwd'])}")
    c.expect("web sees the client's real address, not gw's", seen == {EXT},
             f"source addresses web saw: {sorted(seen) or 'none'}\n"
             "inbound connections need their destination rewritten, not their source")
    c.expect("ext2 can use the forward as well",
             lambda: tcp_probe(ext2, GW_WAN, PUB) == ("open", "hello from web"))
    c.expect("nothing else of the inside is reachable from outside",
             lambda: tcp_probe(ext, GW_WAN, SVC)[0] != "open" and not ping(ext, H1))

    c.section("Hairpin: the inside uses the public address too")
    seen = syn_sources(web, lambda: res.update(pin=tcp_probe(h1, GW_WAN, PUB)), SVC)
    c.expect(f"h1 connects to {GW_WAN}:{PUB} and is greeted by web",
             res["pin"] == ("open", "hello from web"),
             f"probe says: {' '.join(res['pin'])}; web saw SYNs from: {sorted(seen) or 'nobody'}\n"
             "if web sees h1's own address it answers h1 directly, and h1 has no "
             "connection to 192.168.8.80: it asked 203.0.113.1")

    c.section("Understanding")
    c.ask("In which hook is the destination of a forwarded connection rewritten?", "prerouting")
    c.ask("In which hook is its source rewritten?", "postrouting")
    c.ask("Why prerouting and not later: which decision must come after the "
          "destination is rewritten (one word)?", ["routing", "route", "forwarding"])
    c.ask("While h1 holds a connection to ext open, list gw's conntrack table. Which "
          "destination address does the *reply* tuple of that entry have?", GW_WAN, kind="ip")
    c.ask("How many packets of one TCP connection pass the rules of a nat chain?", 1, kind="int")
    c.ask("In the hairpin case, which source address does web see?", GW_LAN, kind="ip")
    c.ask("masquerade or snat: which one looks the address up on the outgoing "
          "interface every time, and so suits a link whose address changes?", "masquerade")
    c.ask("Two inside hosts connect to the same server from the same source port. "
          "What does NAT change for the second one besides the address?",
          ["source port", "the source port", "port", "sport", "the port"])
