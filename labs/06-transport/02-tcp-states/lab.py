import random
import sys

from netlab.checks import capture, start_service, tcp, wait_for

TITLE = "TCP: handshake, options and the state machine"
REQUIRES = ["ip", "ss", "tcpdump"]

SRV = "10.6.20.2"
BEHAVIOURS = ("echo", "close", "reset", "hold", "closed")

# Connect, wait a moment for a greeting, close.
CLIENT = (
    "import socket, sys\n"
    "s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)\n"
    "s.settimeout(0.5)\n"
    "try:\n"
    "    s.recv(100)\n"
    "except OSError:\n"
    "    pass\n"
    "s.close()\n"
)


def build(net):
    h1, r1, srv = net.chain(["h1", "r1", "srv"], ["10.6.2.0/24", "10.6.20.0/24"])
    # The link to srv has a smaller MTU than Ethernet's 1500, different each run.
    mtu = net.choose("mtu", range(1340, 1481, 20))
    r1.must(f"ip link set dev eth1 mtu {mtu}")
    srv.must(f"ip link set dev eth0 mtu {mtu}")
    # Five ports, each with its own behaviour. Which is which is for the learner
    # to find out.
    ports = random.sample(range(7001, 7100), len(BEHAVIOURS))
    net.data["ports"] = dict(zip(BEHAVIOURS, ports))
    for mode, port in net.data["ports"].items():
        if mode != "closed":
            start_service(srv, mode, port=port, mode=mode)


def show(net):
    ports = ", ".join(str(p) for p in sorted(net.data["ports"].values()))
    print(f"  srv is {SRV}. The ports to investigate: {ports}")


def handshake(net, port):
    """Open a connection from h1 to srv:port; return (SYN, SYN-ACK) as seen on srv."""
    h1, srv = net["h1"], net["srv"]
    frames = capture(srv, "eth0", during=lambda: h1.run([sys.executable, "-c", CLIENT, SRV, port], timeout=8))
    segs = [t for t in map(tcp, frames) if t and port in (t.sport, t.dport)]
    syn = next((t for t in segs if t.has(t.SYN)), None)
    synack = next((t for t in segs if t.has(t.SYN, t.ACK)), None)
    return syn, synack


def checks(net, c):
    ports = net.data["ports"]
    syn, synack = handshake(net, ports["echo"])

    c.section("Options")
    c.expect("h1's SYN reaches srv and is answered with a SYN-ACK", bool(syn and synack))
    if not (syn and synack):
        return
    c.expect("h1 no longer offers TCP timestamps: its SYN has no timestamp option",
             "ts" not in syn.options, f"options in h1's SYN: {sorted(syn.options)}")
    c.expect("srv tells clients to send it segments of at most 1000 bytes (MSS 1000 in its SYN-ACK)",
             synack.options.get("mss") == 1000, f"MSS in srv's SYN-ACK: {synack.options.get('mss')}\n"
             "a route can carry the MSS to advertise: advmss")
    c.expect("the connection still works",
             lambda: wait_for(lambda: handshake(net, ports["close"])[1] is not None, timeout=3))

    c.section("What you observed")
    c.ask("Which of the ports has no listener (srv answers the SYN with a RST)?",
          ports["closed"], kind="int")
    c.ask("On which port does srv close first, right after its greeting?", ports["close"], kind="int")
    c.ask("Which port aborts the connection with a RST after the greeting?", ports["reset"], kind="int")
    c.ask("Which port accepts the connection and then never closes its side, "
          "even after you close yours?", ports["hold"], kind="int")
    c.ask("On that port, after your client has closed: state of srv's socket, as `ss` prints it?",
          ["close-wait", "close_wait", "closewait"])
    c.ask("...and the state of h1's socket?", ["fin-wait-2", "fin_wait_2", "finwait2", "fin-wait2"])
    c.ask("When the lab started, which MSS did srv announce in its SYN-ACK?",
          net.data["mtu"] - 40, kind="int")
    c.ask("Window scale (shift count) in srv's SYN-ACK?", synack.options.get("wscale", 0), kind="int")

    c.section("Understanding")
    c.ask("The flags byte of a SYN-ACK, in hex?", 0x12, kind="hex")
    c.ask("How many sequence numbers does a SYN consume?", 1, kind="int")
    c.ask("State of the side that closed first once the close is complete, as `ss` prints it?",
          ["time-wait", "time_wait", "timewait"])
    c.ask("How many seconds does Linux keep a socket in that state?", 60, kind="int")
    c.ask("Option kind number of the MSS option?", 2, kind="int")
    c.ask("Can the window scale option appear in a segment that is not a SYN (yes/no)?", "no")
