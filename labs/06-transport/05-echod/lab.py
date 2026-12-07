import os
import subprocess
import sys
import time

from netlab.checks import HERE, running, wait_for

TITLE = "The sockets API in depth: an epoll server"
REQUIRES = ["ip", "gcc", "make", "ss", "tcpdump"]

SRV = "10.6.5.2"
PORT = 7777
TEST = HERE / "echotest.py"


def build(net):
    h1, srv = net.node("h1"), net.node("srv")
    net.link(h1, srv, a_ip="10.6.5.1/24", b_ip=f"{SRV}/24")


def show(net):
    print(f"  srv is {SRV}; echod is to listen on port {PORT}")
    print(f"  test clients:  netlab sh h1 python3 {TEST} basic|many|big|rst {SRV} {PORT}")


def listening(node, port):
    out = node.run(["ss", "-Hltn", f"sport = :{port}"]).out
    return [l.split()[3] for l in out.splitlines() if len(l.split()) > 3]


def cpu_ticks(pid):
    """User plus system CPU time of a process, in clock ticks."""
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def checks(net, c):
    binary = c.build("echod")
    if not binary:
        return
    h1, srv = net["h1"], net["srv"]

    def client(test, *extra, timeout=30):
        r = h1.run([sys.executable, TEST, test, SRV, PORT, *extra], timeout=timeout)
        return r.ok, (r.out + r.err).strip()[-400:]

    with running(srv, [binary, PORT]) as p:
        c.section("Listening")
        addrs = wait_for(lambda: listening(srv, PORT), timeout=3)
        c.expect(f"echod listens on port {PORT} on every address",
                 not p.early_exit and bool(addrs) and addrs[0].startswith(("0.0.0.0:", "*:")),
                 f"listening sockets: {addrs or 'none'}\n{p.output[-300:] if p.early_exit else ''}")
        if p.early_exit or not addrs:
            return

        c.section("Echo")
        ok, why = client("basic")
        c.expect("a client gets back what it sent", ok, why)
        ok, why = client("many")
        c.expect("40 clients at once are all served, while another one sits connected and silent",
                 ok, why + "\none blocking read() on a silent client stalls everybody")

        c.section("A client that does not read")
        ok, why = client("big", timeout=60)
        c.expect("2 MB sent before anything is read back: every byte returns, then the "
                 "server closes; others are served meanwhile", ok,
                 why + "\nwrite() to a full socket must not block, and must not lose what did not fit")

        c.section("Idle means idle")
        holder = h1.popen([sys.executable, TEST, "hold", SRV, PORT, "3"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        holder.stdout.readline()
        before = cpu_ticks(p.pid)
        time.sleep(1.5)
        used = cpu_ticks(p.pid) - before
        holder.kill()
        holder.wait()
        c.expect("with only an idle client connected, echod uses no CPU",
                 used <= 10, f"used {used / os.sysconf('SC_CLK_TCK'):.2f}s of CPU in 1.5s\n"
                 "asking epoll for EPOLLOUT when there is nothing to write makes the loop spin")

        c.section("Clients that abort")
        ok, why = client("rst")
        c.expect("clients resetting their connections do not kill or stall the server",
                 ok and p.poll() is None, why + "\nan error on one connection must close that connection, not the "
                 "server; a write to a reset connection can also raise SIGPIPE")

        # Leave a connection established while the server goes away.
        holder = h1.popen([sys.executable, TEST, "hold", SRV, PORT, "6"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        holder.stdout.readline()

    c.section("Restart")
    try:
        with running(srv, [binary, PORT], startup=0.3) as p:
            addrs = wait_for(lambda: listening(srv, PORT), timeout=2)
            ok, why = client("basic") if addrs else (False, "")
            c.expect("started again at once, while a connection of the old instance lingers: "
                     "it binds the port and serves",
                     not p.early_exit and bool(addrs) and ok,
                     (p.output[-300:] or why) + "\nSO_REUSEADDR, set before bind()")
    finally:
        holder.kill()
        holder.wait()

    c.section("Understanding")
    c.ask("What does read()/recv() return when the peer has sent FIN and all data "
          "has been read (a number)?", 0, kind="int")
    c.ask("errno of a non-blocking read with nothing to read (name)?",
          ["eagain", "ewouldblock"])
    c.ask("Which signal does a write to a connection the peer has reset raise?", "sigpipe")
    c.ask("Which send() flag suppresses that signal?", "msg_nosignal")
    c.ask("Which epoll event says a socket can take more data?", "epollout")
    c.ask("Which queue does the second argument of listen() limit: connections "
          "that completed the handshake, or those still in it (completed/handshake)?",
          "completed")
    c.ask("Which socket option lets several processes each bind their own "
          "listening socket to the same port, with the kernel sharing connections "
          "among them?", "so_reuseport")
