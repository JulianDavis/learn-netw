import random

TITLE = "Write an ARP scanner"
REQUIRES = ["ip", "gcc", "make"]


def build(net):
    # h1 is the scanner at .1; four more hosts at randomised last octets.
    octets = random.sample(range(2, 250), 4)
    net.data["octets"] = sorted(octets)
    hosts = {"h1": "10.3.2.1/24"}
    for i, o in enumerate(sorted(octets), start=2):
        hosts[f"h{i}"] = f"10.3.2.{o}/24"
    net.lan("sw1", hosts)


def checks(net, c):
    binary = c.build("arpscan")
    if not binary:
        return

    h1 = net["h1"]
    # The deterministic netlab MACs: read them back rather than recomputing.
    expected = []
    for i, o in enumerate(net.data["octets"], start=2):
        expected.append((f"10.3.2.{o}", net[f"h{i}"].mac("eth0").lower()))
    expected.sort(key=lambda p: tuple(int(x) for x in p[0].split(".")))
    want = "".join(f"{ip} {mac}\n" for ip, mac in expected)

    r = h1.run([binary, "eth0"], timeout=10)
    c.expect("arpscan exits 0", r.ok, (r.err or "").strip())

    got_lines = [l.strip().lower() for l in r.out.splitlines() if l.strip()]
    want_lines = [l for l in want.splitlines()]

    c.expect(f"found exactly the {len(expected)} responders", len(got_lines) == len(want_lines),
             f"expected {len(want_lines)} lines, got {len(got_lines)}:\n{r.out}")
    c.expect("each line is '<ip> <mac>', correct and sorted by IP",
             got_lines == want_lines,
             "expected:\n  " + "\n  ".join(want_lines) + "\ngot:\n  " + "\n  ".join(got_lines))
    c.expect("h1 itself is not listed among the responders",
             all(not l.startswith("10.3.2.1 ") for l in got_lines))

    c.section("Understanding")
    c.ask("Which ioctl reads an interface's IPv4 address (name, e.g. SIOCGIFADDR)?",
          "siocgifaddr")
    c.ask("Binding the socket to which EtherType makes the kernel deliver only "
          "ARP (hex)?", 0x0806, kind="hex")
    c.ask("Can a host that drops all pings still be found by ARP scan (yes/no)?", "yes")
    c.ask("Does an ARP scan see hosts on the other side of the default gateway "
          "(yes/no)?", "no")
