import random
import sys

from netlab.checks import HERE, capture, start_service, tcp

TITLE = "Break/fix: the service is up but clients cannot use it"
REQUIRES = ["ip", "ss", "nstat", "tcpdump"]

C1 = "10.6.6.10"
SERVERS = {"s1": "10.6.6.21", "s2": "10.6.6.22", "s3": "10.6.6.23"}
PORT = 8080
TEST = HERE / "tcpsvc.py"
FAULTS = ("bind", "backlog", "mss")


def build(net):
    net.lan("sw1", {"c1": f"{C1}/24", **{s: f"{ip}/24" for s, ip in SERVERS.items()}})
    # One TCP segment per packet on the client, so that the size of what is on
    # the wire is the size TCP chose (lab 1.3 on segmentation offload).
    net["c1"].must("ip link set dev eth0 gso_max_segs 1")

    # Each server has one fault, a different one each. Which server got which
    # changes from run to run.
    order = random.sample(FAULTS, len(FAULTS))
    net.data["faults"] = dict(zip(SERVERS, order))
    for name, fault in net.data["faults"].items():
        srv, ip = net[name], SERVERS[name]
        conf = {"bind": "0.0.0.0", "port": PORT, "backlog": 128, "mode": "echo"}
        if fault == "bind":         # listening where no client can reach it
            conf["bind"] = "127.0.0.1"
        elif fault == "backlog":    # an accept queue too short for a burst of clients
            conf["backlog"] = 1
        else:                       # promises to receive more than its interface accepts
            srv.must("ip link set dev eth0 mtu 1300")
            srv.must(f"ip route change 10.6.6.0/24 dev eth0 src {ip} advmss 1460")
        start_service(srv, "web", **conf)


def show(net):
    print(f"  three servers run the same service on port {PORT}:")
    for name, ip in SERVERS.items():
        print(f"    {name}  {ip}   config: /run/netlab/{name}-web.conf")
    print(f"  the client's test:  netlab sh c1 python3 {TEST} test <address> {PORT}")


def probe(net, ip):
    """Run the client's test against one server. Returns (passed, output)."""
    r = net["c1"].run([sys.executable, TEST, "test", ip, PORT], timeout=60)
    return r.ok, r.out.strip()[-600:]


def synack_mss(net, name):
    """The MSS `name` announces to c1, read from a fresh handshake."""
    code = (f"import socket\ntry:\n    socket.create_connection(('{SERVERS[name]}', {PORT}), timeout=2).close()\n"
            "except OSError:\n    pass\n")
    frames = capture(net[name], "eth0", during=lambda: net["c1"].run([sys.executable, "-c", code], timeout=8))
    for t in map(tcp, frames):
        if t and t.has(t.SYN, t.ACK) and t.sport == PORT:
            return t.options.get("mss")
    return None


def checks(net, c):
    c1 = net["c1"]

    c.section("Every server serves the client's test")
    for name, ip in SERVERS.items():
        ok, out = probe(net, ip)
        c.expect(f"{name} ({ip}): 12 connections, each echoing 20000 bytes, all done within 0.8 s",
                 ok, out)

    c.section("Fixed at the server, not worked around at the client")
    c.expect("c1's eth0 still has MTU 1500",
             (c1.link("eth0") or {}).get("mtu") == 1500)
    c.expect("c1 has no route with a reduced MTU towards the servers",
             lambda: not any("mtu" in m for ip in SERVERS.values()
                             for m in (c1.route_get(ip) or {}).get("metrics", [])))
    for name in SERVERS:
        mtu = (net[name].link("eth0") or {}).get("mtu")
        mss = synack_mss(net, name)
        c.expect(f"{name} announces an MSS that fits its own interface",
                 bool(mss) and bool(mtu) and mss + 40 <= mtu,
                 f"MSS in its SYN-ACK: {mss}, MTU of its eth0: {mtu}")

    c.section("Diagnosis")
    by_fault = {fault: name for name, fault in net.data["faults"].items()}
    c.ask("Which server refused connections outright (s1/s2/s3)?", by_fault["bind"])
    c.ask("Which server was losing connection attempts because its accept queue "
          "was full (s1/s2/s3)?", by_fault["backlog"])
    c.ask("Which server announced an MSS larger than its interface would receive "
          "(s1/s2/s3)?", by_fault["mss"])
    c.ask("Which column of `ss -ltn` shows a listening socket's backlog?",
          ["send-q", "sendq", "send q"])
    c.ask("Which `nstat` counter rises each time a connection is dropped because "
          "the accept queue is full?", ["tcpextlistenoverflows", "listenoverflows",
                                         "tcpextlistendrops", "listendrops"])
    c.ask("A client's connect() fails immediately with 'Connection refused'. "
          "Which TCP flag did it receive?", "rst")
    c.ask("How long does Linux wait before retransmitting an unanswered SYN "
          "for the first time, in seconds?", 1, kind="int")
