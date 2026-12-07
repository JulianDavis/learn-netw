import json

from netlab.checks import ping, start_service, tcp_probe

TITLE = "Netfilter hooks and the packet path"
REQUIRES = ["ip", "nft", "tcpdump"]

H1, H2 = "10.8.1.2", "10.8.2.2"
R1_A, R1_B = "10.8.1.1", "10.8.2.1"
PORT = 8080
HOOKS = ("prerouting", "input", "forward", "output", "postrouting")

# One counter per hook, in a table of its own, ahead of everything else.
TAP = "table ip tap {\n" + "".join(
    f"    counter {h} {{ }}\n" for h in HOOKS) + "".join(
    f"    chain {h} {{ type filter hook {h} priority -350; counter name \"{h}\"; }}\n" for h in HOOKS) + "}\n"


def build(net):
    h1, r1, h2 = net.chain(["h1", "r1", "h2"], ["10.8.1.0/24", "10.8.2.0/24"])
    r1.must(["nft", "-f", "-"], input=TAP)
    for node in (h1, r1, h2):
        start_service(node, "web", greet=node.name, bind="0.0.0.0", port=PORT, backlog=64, mode="echo")


def show(net):
    print(f"  h1 {H1} ---- {R1_A} r1 {R1_B} ---- {H2} h2")
    print(f"  all three run a TCP service on port {PORT} that greets with its node's name")
    print("  r1 counts packets at each of the five IPv4 hooks:")
    print("    netlab sh r1 nft list counters      netlab sh r1 nft reset counters")


def tap_intact(r1):
    try:
        rules = json.loads(r1.run(["nft", "-j", "list", "table", "ip", "tap"]).out)["nftables"]
    except (ValueError, KeyError):
        return False
    return {c["chain"].get("hook") for c in rules if "chain" in c} == set(HOOKS)


def checks(net, c):
    h1, r1, h2 = net["h1"], net["r1"], net["h2"]
    is_open = lambda node, ip: tcp_probe(node, ip, PORT)[0] == "open"

    c.section("Packets addressed to r1 itself")
    c.expect("h1 gets no answer when it pings r1, on either of r1's addresses",
             lambda: not ping(h1, R1_A) and not ping(h1, R1_B),
             "which hook sees only packets that are for the router itself?")
    c.expect("h2 can still ping r1", lambda: ping(h2, R1_B))
    c.expect("h1 can still ping h2, through r1", lambda: ping(h1, H2),
             "a forwarded packet does not pass the hook that local deliveries pass")

    c.section("Packets r1 itself sends")
    c.expect(f"r1 cannot open a connection to h2's port {PORT}",
             lambda: not is_open(r1, H2), "which hook sees only what the router's own sockets send?")
    c.expect("r1 can still ping h2", lambda: ping(r1, H2))
    c.expect(f"h1 can connect to r1's port {PORT}", lambda: is_open(h1, R1_A))

    c.section("Packets r1 forwards")
    c.expect(f"h2 can open a connection to h1's port {PORT}", lambda: is_open(h2, H1),
             "its replies travel from h1 to h2, with *source* port 8080: they must pass")
    c.expect(f"h1 cannot open one to h2's port {PORT}", lambda: not is_open(h1, H2))

    c.section("The counters are still in place")
    c.expect("table ip tap still has its five chains", lambda: tap_intact(r1))

    c.section("Understanding")
    c.ask("Reset the counters, then send one ping from h1 to h2 (one request, one "
          "reply). What does r1's forward counter show?", 2, kind="int")
    c.ask("And its input counter?", 0, kind="int")
    c.ask("How many of the five hooks does a forwarded packet pass?", 3, kind="int")
    c.ask("How many does a packet pass that r1's own socket sends?", 2, kind="int")
    c.ask("Between which hook and the next is the routing decision made for a packet "
          "arriving from the network (name the hook before it)?", "prerouting")
    c.ask("At which priority does connection tracking sit in prerouting (a negative number)?",
          -200, kind="int")
    c.ask("In the forward hook, a rule may match both the input and the output interface. "
          "Which of the two is unknown in prerouting (input/output)?", "output")
    c.ask("Which nft command shows, live, every rule a packet marked with "
          "`meta nftrace set 1` passes (three words)?", "nft monitor trace")
