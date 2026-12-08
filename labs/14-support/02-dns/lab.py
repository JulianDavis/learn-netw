import json
import random
import sys
import time

from netlab import dnsd
from netlab.checks import HERE, TCP, capture, tcp, udp
from netlab.core import STATE_DIR

TITLE = "DNS: from a query to an iterative resolver"
REQUIRES = ["ip", "gcc", "make"]

DNSD = HERE / "dnsd.py"
H1, GW = "10.14.10.10", "10.14.10.1"
ROOT = "10.14.20.2"
TTL = 300


def build(net):
    tag = lambda: f"{random.randrange(0x10000):04x}"
    o = random.sample(range(10, 250), 5)
    d = net.data
    d.update(
        servers={"root": ROOT, "nic-lab": f"10.14.20.{o[0]}", "nic-net": f"10.14.20.{o[1]}",
                 "ns1": f"10.14.20.{o[2]}", "ns2": f"10.14.20.{o[3]}", "res": f"10.14.20.{o[4]}"},
        corp=f"corp-{tag()}.lab", shop=f"shop-{tag()}.lab", host=f"host-{tag()}.net",
        bank=f"bank-{tag()}.lab", pit=f"pit-{tag()}.lab", token=tag() + tag(),
        hosts={k: f"10.14.{random.randrange(30, 40)}.{random.randrange(2, 250)}"
               for k in ("www", "mail", "files", "shop-www", "bank")},
        pool=[f"10.14.40.{n}" for n in random.sample(range(2, 250), 40)],
        fake=[f"10.66.66.{n}" for n in random.sample(range(2, 250), 4)])
    s, corp, shop, host, bank, pit = d["servers"], d["corp"], d["shop"], d["host"], d["bank"], d["pit"]

    net.router("gw")
    net.link(net.node("h1"), net["gw"], a_ip=f"{H1}/24", b_ip=f"{GW}/24")
    net.lan("sw", {"gw": "10.14.20.1/24", **{name: f"{ip}/24" for name, ip in s.items()}})
    net.autoroute()

    zones = {
        "root": {"zones": {"": {"records": [["", "NS", "a.root-servers.net"]], "delegations": {
            "lab": [["ns.nic.lab", s["nic-lab"]]], "net": [["ns.nic.net", s["nic-net"]]]}}}},
        "nic-lab": {"zones": {"lab": {"records": [["lab", "NS", "ns.nic.lab"], ["ns.nic.lab", "A", s["nic-lab"]]],
                                      "delegations": {corp: [[f"ns1.{corp}", s["ns1"]]],
                                                      bank: [[f"ns.{bank}", s["ns1"]]],
                                                      shop: [[f"ns.{host}", None]],      # no glue: out of bailiwick
                                                      pit: [[f"ns.{pit}", s["ns2"]]]}}}},
        "nic-net": {"zones": {"net": {"records": [["net", "NS", "ns.nic.net"], ["ns.nic.net", "A", s["nic-net"]]],
                                      "delegations": {host: [[f"ns.{host}", s["ns2"]]]}}}},
        "ns1": {"zones": {
            corp: {"records": [
                [corp, "NS", f"ns1.{corp}"], [f"ns1.{corp}", "A", s["ns1"]],
                [corp, "TXT", [f"token={d['token']}"]],
                [f"www.{corp}", "A", d["hosts"]["www"]], [f"mail.{corp}", "A", d["hosts"]["mail"]],
                [f"intranet.{corp}", "CNAME", f"www.{corp}"],
                [f"docs.{corp}", "CNAME", f"files.{shop}"],
                [f"loop1.{corp}", "CNAME", f"loop2.{corp}"], [f"loop2.{corp}", "CNAME", f"loop1.{corp}"],
                *[[f"pool.{corp}", "A", ip] for ip in d["pool"]]]},
            bank: {"records": [[bank, "NS", f"ns.{bank}"], [f"ns.{bank}", "A", s["ns1"]],
                               [f"www.{bank}", "A", d["hosts"]["bank"]]]}},
                "delay": {bank: 0.3}},
        "ns2": {"zones": {
            host: {"records": [[host, "NS", f"ns.{host}"], [f"ns.{host}", "A", s["ns2"]]]},
            shop: {"records": [[shop, "NS", f"ns.{host}"], [f"files.{shop}", "A", d["hosts"]["files"]],
                               [f"www.{shop}", "A", d["hosts"]["shop-www"]]]}},
                "lame": [pit]},
    }
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    for node, conf in zones.items():
        for z in conf["zones"].values():
            z["ttl"] = TTL
        path = STATE_DIR / f"{node}-dns.json"
        path.write_text(json.dumps({"bind": s[node], **conf}))
        net[node].spawn([sys.executable, DNSD, "auth", path], name="dns")
    net["res"].spawn([sys.executable, DNSD, "recurse", s["res"], ROOT], name="resolver")
    path = STATE_DIR / "gw-forge.json"
    path.write_text(json.dumps({"match": bank, "fake": d["fake"]}))
    net["gw"].spawn([sys.executable, DNSD, "forge", "eth0", path], name="forge")
    time.sleep(0.6)


def show(net):
    d = net.data
    print(f"  h1 (you, {H1}) -- gw -- 10.14.20.0/24, where the name servers are:")
    print(f"    a root server   {ROOT}")
    print(f"    a resolver      {d['servers']['res']}      (recursive: it does the work for you)")
    print("    and the servers of .lab, .net and the zones below them, at addresses")
    print("    that only the DNS itself will tell you")
    print(f"  names to try: www.{d['corp']}  intranet.{d['corp']}  docs.{d['corp']}  pool.{d['corp']}")
    print(f"                www.{d['shop']}  www.{d['bank']}  www.{d['pit']}")


def checks(net, c):
    binary = c.build("dnsq")
    if not binary:
        return
    h1, gw = net["h1"], net["gw"]
    d = net.data
    s, corp, shop, host, bank, pit = d["servers"], d["corp"], d["shop"], d["host"], d["bank"], d["pit"]
    hosts = d["hosts"]

    def run(*args, sniff=None, timeout=20):
        """dnsq on h1. Returns (result, stdout lines, seconds, frames captured on `sniff`)."""
        res = {}

        def go():
            t0 = time.monotonic()
            res["r"] = h1.run([binary, *args], timeout=timeout)
            res["took"] = time.monotonic() - t0
        frames = capture(*sniff, during=go) if sniff else go() or []
        return res["r"], [l.strip() for l in res["r"].out.splitlines() if l.strip()], res["took"], frames

    def queries(frames, pkttype):
        """DNS queries from h1 among the frames, as (destination, Message, UDP)."""
        out = []
        for f in frames:
            u = udp(f)
            if u and f.pkttype == pkttype and u.ip.src == H1 and u.dport == 53:
                out.append((u.ip.dst, dnsd.parse(u.data), u))
        return out

    def no_ttl(lines):
        return sorted(" ".join(w for i, w in enumerate(l.split()) if i != 2) if not l.startswith("status") else l
                      for l in lines)

    def said(r, lines):
        return f"exit status {r.rc}, printed:\n" + "\n".join(lines) + f"\n{r.err.strip()[-300:]}"

    c.section("Asking a resolver")
    name = f"www.{corp}"
    r, lines, took, frames = run(s["res"], name, sniff=(net["res"], "eth0"))
    c.expect(f"`dnsq {s['res']} {name}` prints the status line and the address, and exits 0",
             r.ok and no_ttl(lines) == sorted(["status NOERROR rd ra", f"answer {name} A {hosts['www']}"]),
             said(r, lines) + f"\nexpected:\nstatus NOERROR rd ra\nanswer {name} <ttl> A {hosts['www']}")
    seen = queries(frames, "host")
    q = seen[0][1] if seen else None
    c.expect("one query on the wire: recursion desired, one question, nothing else",
             len(seen) == 1 and bool(q) and q.flags == dnsd.RD and q.qname == name and q.qtype == 1
             and not (q.answer or q.authority or q.additional),
             f"the resolver saw {[(dst, m) for dst, m, _ in seen] or 'no query from h1'}")
    ids, ports = {q.id} if q else set(), {seen[0][2].sport} if seen else set()
    for _ in range(3):
        _, _, _, frames = run(s["res"], name, sniff=(net["res"], "eth0"))
        for _, m, u in queries(frames, "host"):
            if m:
                ids.add(m.id)
                ports.add(u.sport)
    c.expect("four runs, four different IDs and source ports", len(ids) >= 3 and len(ports) >= 3,
             f"IDs seen: {sorted(f'{i:04x}' for i in ids)}; source ports: {sorted(ports)}")
    r, lines, took, _ = run(s["res"], f"nope.{corp}")
    c.expect("a name that does not exist: `status NXDOMAIN rd ra`, exit status 2",
             r.rc == 2 and lines[:1] == ["status NXDOMAIN rd ra"], said(r, lines))
    r, lines, took, _ = run(GW, name)
    c.expect(f"nothing listens on port 53 of {GW}: no output, exit status 1 within 5 seconds",
             r.rc == 1 and not lines and took < 5, said(r, lines) + f"\nafter {took:.1f}s")

    c.section("Asking the servers that know")
    r, lines, took, _ = run(s["ns1"], name)
    c.expect(f"the zone's own server ({s['ns1']}) answers with authority: `status NOERROR aa rd`",
             r.ok and lines == ["status NOERROR aa rd", f"answer {name} {TTL} A {hosts['www']}"],
             said(r, lines))
    r, lines, took, _ = run(ROOT, name)
    want = ["status NOERROR rd", f"authority lab {TTL} NS ns.nic.lab",
            f"additional ns.nic.lab {TTL} A {s['nic-lab']}"]
    c.expect("the root server does not answer, it refers: no answer section, an NS record "
             "in the authority section, its address in the additional section, exit status 3",
             r.rc == 3 and lines == want, said(r, lines) + "\nexpected:\n" + "\n".join(want))
    r, lines, took, _ = run(s["ns1"], corp, "TXT")
    c.expect("a TXT record", r.ok and lines[1:] == [f"answer {corp} {TTL} TXT token={d['token']}"],
             said(r, lines))

    c.section("An answer that does not fit in a datagram")
    name = f"pool.{corp}"
    r, lines, took, frames = run(s["ns1"], name, sniff=(net["ns1"], "eth0"))
    syn = [t for t in map(tcp, frames) if t and t.ip.src == H1 and t.dport == 53 and t.has(TCP.SYN)]
    c.expect(f"`dnsq {s['ns1']} {name}`: the UDP answer has TC set, so dnsq asks again over TCP",
             bool(syn), "no TCP connection from h1 to port 53 was seen\n" + said(r, lines[:3]))
    c.expect("and prints all 40 addresses",
             r.ok and sorted(lines[1:]) == sorted(f"answer {name} {TTL} A {ip}" for ip in d["pool"])
             and lines[0] == "status NOERROR aa rd",
             f"exit status {r.rc}, {len(lines) - 1 if lines else 0} records printed, first lines:\n"
             + "\n".join(lines[:4]) + "\nthe server sends its TCP answer in several pieces: "
             "read until you have the two length bytes, then until you have the message")

    c.section("Answers nobody asked the server for")
    name = f"www.{bank}"
    r, lines, took, _ = run(s["ns1"], name)
    c.expect(f"`dnsq {s['ns1']} {name}`: five forged responses arrive before the real one; "
             "dnsq prints the real one",
             r.ok and lines == ["status NOERROR aa rd", f"answer {name} {TTL} A {hosts['bank']}"],
             said(r, lines) + f"\nthe real address is {hosts['bank']}. The forgeries, in order: "
             "a wrong ID; the right ID from another address; from another port; "
             "the right ID with another question; the query itself, sent back")

    c.section("Resolving it yourself")
    name = f"www.{corp}"
    r, lines, took, frames = run("-i", ROOT, name, sniff=(gw, "eth1"))
    seen = queries(frames, "outgoing")
    c.expect(f"`dnsq -i {ROOT} {name}` prints the address and exits 0",
             r.ok and lines == [f"answer {name} {TTL} A {hosts['www']}"], said(r, lines))
    c.expect("it asked the root server, then the server of lab, then the server of the zone",
             [dst for dst, _, _ in seen] == [ROOT, s["nic-lab"], s["ns1"]],
             f"queries went to {[dst for dst, _, _ in seen]}\nexpected {[ROOT, s['nic-lab'], s['ns1']]}")
    c.expect("each time for the full name, without the recursion-desired flag",
             bool(seen) and all(m and m.qname == name and m.flags == 0 for _, m, _ in seen),
             f"{[m for _, m, _ in seen]}")
    name = f"intranet.{corp}"
    r, lines, took, _ = run("-i", ROOT, name)
    want = [f"answer {name} {TTL} CNAME www.{corp}", f"answer www.{corp} {TTL} A {hosts['www']}"]
    c.expect("an alias inside the zone: the CNAME record and the address it leads to",
             r.ok and lines == want, said(r, lines) + "\nexpected:\n" + "\n".join(want))
    name = f"www.{shop}"
    r, lines, took, frames = run("-i", ROOT, name, sniff=(gw, "eth1"))
    seen = queries(frames, "outgoing")
    c.expect(f"{shop} is delegated to ns.{host}, without an address: dnsq resolves that name first",
             r.ok and lines == [f"answer {name} {TTL} A {hosts['shop-www']}"]
             and any(m and m.qname == f"ns.{host}" for _, m, _ in seen),
             said(r, lines) + f"\nqueries: {[(dst, m.qname if m else None) for dst, m, _ in seen]}")
    name = f"docs.{corp}"
    r, lines, took, _ = run("-i", ROOT, name)
    want = [f"answer {name} {TTL} CNAME files.{shop}", f"answer files.{shop} {TTL} A {hosts['files']}"]
    c.expect("an alias that leads into another zone: start again at the root for the target",
             r.ok and lines == want, said(r, lines) + "\nexpected:\n" + "\n".join(want))
    r, lines, took, _ = run("-i", ROOT, f"nope.{corp}")
    c.expect("a name that does not exist: no output, exit status 2", r.rc == 2 and not lines, said(r, lines))
    r, lines, took, _ = run("-i", ROOT, f"www.{corp}", "TXT")
    c.expect("a name without a record of the type asked for: no output, exit status 3",
             r.rc == 3 and not lines, said(r, lines))
    name = f"www.{bank}"
    r, lines, took, _ = run("-i", ROOT, name)
    c.expect("the forger cannot mislead the iteration either",
             r.ok and lines == [f"answer {name} {TTL} A {hosts['bank']}"], said(r, lines))

    c.section("Lookups that never end")
    r, lines, took, _ = run("-i", ROOT, f"loop1.{corp}")
    c.expect("two aliases that point at each other: exit status 1 within 5 seconds",
             r.rc == 1 and not lines and took < 5, said(r, lines) + f"\nafter {took:.1f}s")
    r, lines, took, frames = run("-i", ROOT, f"www.{pit}", sniff=(gw, "eth1"))
    n = len(queries(frames, "outgoing"))
    c.expect("a server that refers every query back to itself: exit status 1 after at most 64 queries",
             r.rc == 1 and not lines and n <= 64 and took < 10,
             said(r, lines) + f"\n{n} queries in {took:.1f}s")

    c.section("What you saw")
    c.ask(f"Ask the resolver for mail.{corp} twice, a few seconds apart. Which field of the "
          "answer is different the second time?", ["ttl", "the ttl", "time to live"])
    c.ask(f"{corp} has a TXT record. What is the value of token in it?", d["token"])
    c.ask(f"Which address does the name server of {shop} have?", s["ns2"], kind="ip")
    c.ask("Which flag (two letters) says that an answer comes from a server of the zone "
          "itself and not from a cache?", "aa")
    c.ask("How many bytes can a DNS message over UDP have, if the client did not say it accepts more?",
          512, kind="int")
    c.ask("How many bits of a query can an off-path forger not know and must guess, when "
          "the source port is random too (ID plus port)?", 32, kind="int")
