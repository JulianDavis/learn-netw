import random
import sys

from netlab.checks import HERE, capture, ping, running, udp, udp_probe

TITLE = "Packets in user space: NFQUEUE"
REQUIRES = ["ip", "nft", "gcc", "make", "tcpdump"]

H1, H2 = "10.8.5.2", "10.8.6.2"
PORT = 9000


def build(net):
    h1, r1, h2 = net.chain(["h1", "r1", "h2"], ["10.8.5.0/24", "10.8.6.0/24"])
    q = net.data["queue"] = random.randrange(10, 200)
    r1.must(["nft", "-f", "-"], input=f"""
table ip q {{
    chain forward {{
        type filter hook forward priority filter;
        udp dport {PORT} queue num {q}
    }}
}}
""")
    h2.spawn([sys.executable, HERE / "udpsvc.py", "echo", PORT], name="udp-echo")


def show(net):
    print(f"  h1 {H1} ---- r1 ---- {H2} h2")
    print(f"  h2 echoes every datagram it gets on UDP port {PORT}")
    print(f"  r1 hands every forwarded datagram for that port to queue {net.data['queue']}:")
    print("    netlab sh r1 nft list ruleset")
    print(f"  to send one:  netlab sh h1 python3 {HERE / 'probe.py'} udp {H2} {PORT} 'some text'")


def checks(net, c):
    binary = c.build("nfq")
    if not binary:
        return
    h1, r1, h2 = net["h1"], net["r1"], net["h2"]
    q = net.data["queue"]
    ask = lambda text, sport=0: udp_probe(h1, H2, PORT, text, sport=sport)

    with running(r1, [binary, q], startup=0.6) as p:
        c.section(f"Bound to queue {q}")
        c.expect("nfq keeps running", not p.early_exit, p.output[-300:])
        if p.early_exit:
            return

        c.section("Verdicts")
        c.expect("an ordinary datagram is accepted: h2 echoes it",
                 lambda: ask("hello there", 40001) == ("reply", H2, "hello there"),
                 "a packet nobody returns a verdict for stays queued and never arrives")
        c.expect("a datagram starting with 'drop' never arrives",
                 lambda: ask("drop this one", 40002)[0] == "timeout")
        big = "x" * 1300
        c.expect("a 1300-byte datagram passes whole",
                 lambda: ask(big, 40003) == ("reply", H2, big),
                 "ask the kernel to copy whole packets: copy mode and copy range")

        c.section("Rewriting")
        res = {}
        frames = capture(h2, "eth0", during=lambda: res.update(r=ask("upper:abc Def-123 xyz", 40004)))
        c.expect("'upper:abc Def-123 xyz' reaches h2 as 'upper:ABC DEF-123 XYZ'",
                 res["r"] == ("reply", H2, "upper:ABC DEF-123 XYZ"),
                 f"h1 got: {' '.join(res['r']) or 'nothing'}\n"
                 "if the changed datagram arrives at h2 with a wrong checksum, h2's kernel discards it:\n"
                 "netlab sh h2 nstat -az UdpInCsumErrors")
        got = [u for f in frames if f.pkttype != "outgoing" and (u := udp(f)) and u.dport == PORT]
        c.expect("the rewritten datagram carries a correct UDP checksum",
                 bool(got) and all(u.checksum_ok for u in got),
                 f"h2 received: {got or 'nothing'}")
        odd = "upper:" + "q" * 37
        c.expect("an odd-length payload is rewritten correctly too",
                 lambda: ask(odd, 40005) == ("reply", H2, odd.upper().replace("UPPER:", "upper:")))

        c.section("Everything gets a verdict")
        replies = [ask(f"burst {i}", 41000 + i)[0] for i in range(25)]
        c.expect("25 datagrams in a row are all echoed", replies.count("reply") == 25,
                 f"{replies.count('reply')} of 25 came back")
        c.expect("traffic that the rule does not queue is unaffected", lambda: ping(h1, H2))

    c.section("What it printed")
    lines = [l.strip() for l in p.output.splitlines() if l.strip()]
    want = [f"{H1}:40001 > {H2}:{PORT} len 11 accept",
            f"{H1}:40002 > {H2}:{PORT} len 13 drop",
            f"{H1}:40003 > {H2}:{PORT} len 1300 accept",
            f"{H1}:40004 > {H2}:{PORT} len 21 rewrite"]
    c.expect("one line per datagram: addresses, ports, payload length, verdict",
             lines[:4] == want, "first lines printed:\n" + "\n".join(lines[:5]) +
             "\nexpected:\n" + "\n".join(want))

    c.section("With nobody bound to the queue")
    c.expect("datagrams for the port are dropped again once nfq has exited",
             lambda: ask("anyone?")[0] == "timeout")

    c.section("Understanding")
    c.ask("What happens to a packet sent to a queue no program is bound to "
          "(dropped/accepted)?", ["dropped", "drop"])
    c.ask("Which word after `queue num N` in the rule makes the kernel accept "
          "such packets instead?", "bypass")
    c.ask("Numeric value of the verdict NF_ACCEPT?", 1, kind="int")
    c.ask("Which netlink protocol family do nftables, conntrack and the queue "
          "all use (the NETLINK_ constant)?", ["netlink_netfilter", "netfilter", "12"])
    c.ask("In which field of the netlink message does the queue number travel "
          "(field of struct nfgenmsg)?", "res_id")
    c.ask("Your program returned a changed packet. Who recomputes the UDP "
          "checksum (program/kernel)?", "program")
    c.ask("Does the kernel wait for your verdict before it forwards the packet (yes/no)?", "yes")
