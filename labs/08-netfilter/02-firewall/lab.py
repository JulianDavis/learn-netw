import sys

from netlab.checks import HERE, ping, start_service, tcp_probe, udp_probe

TITLE = "A stateful firewall with nftables"
REQUIRES = ["ip", "nft", "tcpdump"]

H1, H2, FW_LAN = "10.8.20.11", "10.8.20.12", "10.8.20.1"
FW_WAN, SRV, EXT, ADMIN = "198.51.100.1", "198.51.100.10", "198.51.100.66", "198.51.100.77"
WEB, SSH, ECHO = 8080, 22, 7007


def build(net):
    net.router("fw")
    net.lan("sw1", {"h1": f"{H1}/24", "h2": f"{H2}/24", "fw": f"{FW_LAN}/24"})
    net.lan("sw2", {"fw": f"{FW_WAN}/24", "srv": f"{SRV}/24", "ext": f"{EXT}/24", "admin": f"{ADMIN}/24"})
    net.autoroute()
    for node in ("srv", "h1", "fw"):
        start_service(net[node], "web", greet=node, bind="0.0.0.0", port=WEB, backlog=64, mode="echo")
    start_service(net["fw"], "ssh", bind="0.0.0.0", port=SSH, backlog=64, mode="echo")
    net["srv"].spawn([sys.executable, HERE / "udpsvc.py", "echo", ECHO], name="udp-echo")


def show(net):
    print(f"  inside   10.8.20.0/24    h1 {H1}, h2 {H2}, fw {FW_LAN} (fw's eth0)")
    print(f"  outside  198.51.100.0/24 fw {FW_WAN} (fw's eth1), srv {SRV}, ext {EXT}, admin {ADMIN}")
    print(f"  services: srv tcp/{WEB} and udp/{ECHO} (echo); h1 tcp/{WEB}; fw tcp/{SSH} and tcp/{WEB}")
    print(f"  probes:   netlab sh h1 python3 {HERE / 'probe.py'} tcp {SRV} {WEB}")
    print(f"            netlab sh h1 python3 {HERE / 'probe.py'} udp {SRV} {ECHO} hello")
    print("  the firewall is to live in `table inet fw` on fw, with a set named `mgmt`")


def checks(net, c):
    h1, h2, fw, srv, ext, admin = (net[n] for n in ("h1", "h2", "fw", "srv", "ext", "admin"))
    tcp_open = lambda node, ip, port: tcp_probe(node, ip, port)[0] == "open"

    c.section("Inside to outside: allowed, and the answers come back")
    c.expect("h1 reaches srv's TCP service", lambda: tcp_probe(h1, SRV, WEB) == ("open", "hello from srv"))
    c.expect("h2 gets its datagram echoed by srv", lambda: udp_probe(h2, SRV, ECHO, "hi")[0] == "reply")
    c.expect("h1 can ping srv", lambda: ping(h1, SRV))
    c.expect("a datagram from h1 to a closed port on srv is answered by an ICMP error "
             "that reaches h1", lambda: udp_probe(h1, SRV, 9)[0] == "refused",
             "the ICMP error belongs to no connection of its own, but it is `related` to one")

    c.section("Outside to inside: dropped")
    c.expect("ext cannot open a connection to h1", lambda: not tcp_open(ext, H1, WEB))
    c.expect("ext cannot ping h1", lambda: not ping(ext, H1))
    c.expect("srv cannot open one either, although h1 just talked to it",
             lambda: not tcp_open(srv, H1, WEB),
             "allow answers by connection state, not by address")

    c.section("The firewall itself")
    c.expect("fw answers ping from inside and from outside", lambda: ping(h1, FW_LAN) and ping(ext, FW_WAN))
    c.expect(f"port {SSH} on fw is open to the inside", lambda: tcp_open(h1, FW_LAN, SSH))
    c.expect(f"port {SSH} on fw is closed to ext", lambda: not tcp_open(ext, FW_WAN, SSH))
    c.expect(f"port {WEB} on fw is closed to everyone, inside included",
             lambda: not tcp_open(h1, FW_LAN, WEB) and not tcp_open(ext, FW_WAN, WEB),
             "the input policy is drop; only what you list gets in")
    c.expect("fw's own connections to the outside work", lambda: tcp_open(fw, SRV, WEB),
             "the answers to fw's own packets arrive in the input hook")
    c.expect("fw can talk to itself over loopback", lambda: tcp_open(fw, "127.0.0.1", SSH),
             "many local programs break when lo is filtered")

    c.section("The management set")
    c.expect(f"admin ({ADMIN}) is in the set `mgmt` and reaches port {SSH} from outside",
             lambda: tcp_open(admin, FW_WAN, SSH))
    added = fw.run(["nft", "add", "element", "inet", "fw", "mgmt", f"{{ {EXT} }}"])
    c.expect("adding ext's address to the set opens the port for ext, with no rule changed",
             lambda: added.ok and tcp_open(ext, FW_WAN, SSH),
             (added.err or "").strip() or "the rule must look the source address up in @mgmt")
    fw.run(["nft", "delete", "element", "inet", "fw", "mgmt", f"{{ {EXT} }}"])
    c.expect("removing it closes the port again", lambda: not tcp_open(ext, FW_WAN, SSH))

    c.section("Understanding")
    c.ask("Which conntrack state does the first packet of a connection have?", "new")
    c.ask("Which state does an ICMP error caused by a tracked connection have?", "related")
    c.ask("Which state does a TCP ACK have that belongs to no connection the "
          "firewall has seen?", "invalid")
    c.ask("Which address family lets one nftables table filter IPv4 and IPv6 together?", "inet")
    c.ask("Does the forward chain see a packet that h1 sends to fw's own address (yes/no)?", "no")
    c.ask("A chain's policy is drop and it has no rules. Is a packet matching nothing "
          "dropped or accepted?", ["dropped", "drop"])
    c.ask("An accept verdict in one base chain: can a later base chain on the same hook "
          "still drop the packet (yes/no)?", "yes")
