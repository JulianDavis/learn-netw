import re
import sys

from netlab.checks import HERE, start_service

TITLE = "Reliability and flow control"
REQUIRES = ["ip", "tc", "ping", "ss", "nstat", "tcpdump"]

SRV = "10.6.40.2"
HOLD = 9002             # accepts connections and never reads from them
LOSS = 10               # percent, the loss the learner adds towards srv


def build(net):
    h1, r1, srv = net.chain(["h1", "r1", "srv"], ["10.6.4.0/24", "10.6.40.0/24"])
    # The path is slow in one direction: r1 holds every packet it sends
    # towards srv for a while. How long changes from run to run.
    delay = net.choose("delay", [20, 40, 60, 80])
    r1.must(f"tc qdisc add dev eth1 root netem delay {delay}ms")
    srv.spawn([sys.executable, HERE / "xfer.py", "serve"], name="xfer")
    start_service(srv, "hold", port=HOLD, mode="hold")


def rtt(node, dst, count=5):
    """Median round-trip time in ms, or None.

    r1's ARP requests leave through the same netem qdiscs as everything else
    it sends. With an empty neighbour cache the first ping therefore waits
    two more delays, and a second longer when netem loses the request. So
    the path is used once before it is measured, and one slow ping does not
    move the median."""
    node.run(["ping", "-n", "-q", "-c", 3, "-i", "0.2", "-W", "2", dst], timeout=20)
    out = node.run(["ping", "-n", "-c", count, "-i", "0.2", "-W", "2", dst], timeout=20).out
    times = sorted(float(t) for t in re.findall(r"time=([\d.]+) ms", out))
    return times[len(times) // 2] if times else None


def loss(node, dst, count=400):
    """Percentage of `count` pings that got no answer."""
    out = node.run(["ping", "-n", "-q", "-c", count, "-i", "0.005", "-W", "1", dst], timeout=60).out
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    return 100.0 * (1 - int(m.group(2)) / int(m.group(1))) if m and int(m.group(1)) else None


def checks(net, c):
    h1 = net["h1"]
    delay = net.data["delay"]

    c.section("Delay in both directions")
    got = rtt(h1, SRV)
    c.expect(f"the round-trip time from h1 to srv is about {2 * delay} ms: "
             "the delay towards h1 now matches the one towards srv",
             got is not None and 2 * delay - 8 <= got <= 2 * delay + 25,
             f"measured: {got} ms\nnetem delays what an interface sends: which interface of r1 sends towards h1?")

    c.section(f"{LOSS}% loss towards srv")
    got = loss(h1, SRV)
    c.expect(f"about {LOSS}% of pings from h1 to srv are lost",
             got is not None and 4 <= got <= 17,
             f"measured: {got}%\nloss in one direction only, and keep the delay: "
             "`tc qdisc change` replaces all of a qdisc's parameters")
    got = rtt(h1, SRV, count=8)
    c.expect("the delay is still in place", got is not None and 2 * delay - 8 <= got <= 2 * delay + 25,
             f"round-trip time now: {got} ms")

    c.section("What you measured")
    c.ask("Round-trip time from h1 to srv when the lab started, to the nearest 10 ms?",
          delay, kind="int")
    c.ask("In `ss -ti` output, which word introduces the count of retransmitted segments?",
          ["retrans", "retrans:"])
    c.ask("Which TCP option carries the ranges a receiver has got beyond a hole "
          "(abbreviation)?", "sack")
    c.ask("How many duplicate ACKs make the sender retransmit without waiting "
          "for the timer?", 3, kind="int")
    c.ask(f"After filling the connection to port {HOLD}: which window does srv "
          "advertise (a number)?", 0, kind="int")
    c.ask("Which timer makes the sender probe a closed window (one word)?",
          ["persist", "persistence"])
    c.ask("Linux's minimum retransmission timeout, in milliseconds?", 200, kind="int")
