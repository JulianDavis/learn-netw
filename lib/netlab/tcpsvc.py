#!/usr/bin/env python3
"""A small configurable TCP service for the transport labs, and a client for it.

    tcpsvc.py serve CONFIG              run the service described by CONFIG
    tcpsvc.py test HOST PORT [N] [BYTES]
                                        N connections (default 12), 5 ms apart;
                                        each reads the greeting, sends BYTES
                                        (default 20000) and reads them back

CONFIG is a text file of `key = value` lines:

    name    = alpha        # appears in the greeting
    bind    = 0.0.0.0      # address to listen on; :: takes IPv6 and IPv4
    port    = 8080
    backlog = 64           # the second argument of listen()
    mode    = echo         # echo | close | reset | hold
    greeting = ...         # optional: the first line sent, in place of
                           # "hello from <name>"; {peer} in it becomes the
                           # address the client connected from

The service re-reads CONFIG when it receives SIGHUP (`pkill -HUP -f CONFIG`),
as most daemons do. It takes connections off the listening socket one at a
time, WORK seconds apart, the way a single-threaded server with real work to
do would.

Modes: what happens after the greeting "hello from <name>\\n" is sent.
    echo    everything received is sent back; closes when the client does
    close   the service closes the connection at once
    reset   the service aborts the connection (SO_LINGER with a zero timeout)
    hold    no greeting; the connection is kept open and never read from
"""
import signal
import socket
import struct
import sys
import threading
import time

WORK = 0.03         # seconds between two accept() calls
LIMIT = 0.8         # test: a connection slower than this counts as too slow


def read_config(path):
    conf = {"name": "svc", "bind": "0.0.0.0", "port": "8080", "backlog": "64", "mode": "echo"}
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if "=" in line:
                k, v = line.split("=", 1)
                conf[k.strip()] = v.strip()
    conf["port"], conf["backlog"] = int(conf["port"]), int(conf["backlog"])
    return conf


def handle(conn, peer, conf, held):
    mode = conf["mode"]
    try:
        if mode == "hold":
            held.append(conn)       # keep a reference: never read, never closed
            return
        conn.settimeout(30)
        greeting = conf.get("greeting") or f"hello from {conf['name']}"
        conn.sendall((greeting.replace("{peer}", peer) + "\n").encode())
        if mode == "reset":
            time.sleep(0.2)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif mode == "echo":
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
    except OSError:
        pass
    if mode != "hold":
        conn.close()


def serve(path):
    reload = threading.Event()
    signal.signal(signal.SIGHUP, lambda *_: reload.set())
    conf, lsock, held = None, None, []
    while True:
        if conf is None or reload.is_set():
            reload.clear()
            try:
                new = read_config(path)
            except (OSError, ValueError) as e:
                print(f"config error: {e}", flush=True)
                new = conf
            if new is None:
                return 1
            if lsock is None or (new["bind"], new["port"]) != (conf["bind"], conf["port"]):
                if lsock:
                    lsock.close()
                    lsock = None
                try:
                    s = socket.socket(socket.AF_INET6 if ":" in new["bind"] else socket.AF_INET)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind((new["bind"], new["port"]))
                    s.settimeout(0.2)
                    lsock = s
                except OSError as e:
                    print(f"cannot listen on {new['bind']}:{new['port']}: {e}", flush=True)
            if lsock:
                lsock.listen(new["backlog"])    # on a listening socket this just changes the backlog
                print(f"{new['name']}: listening on {new['bind']}:{new['port']} "
                      f"backlog {new['backlog']} mode {new['mode']}", flush=True)
            conf = new
        if lsock is None:
            time.sleep(0.2)
            continue
        try:
            conn, addr = lsock.accept()
        except socket.timeout:
            continue
        except OSError:
            continue
        threading.Thread(target=handle, args=(conn, addr[0].removeprefix("::ffff:"), dict(conf), held), daemon=True).start()
        time.sleep(WORK)


def one(host, port, nbytes, results, i):
    t0 = time.monotonic()
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.settimeout(5)
        f = s.makefile("rb")
        greeting = f.readline().decode(errors="replace").strip()
        payload = bytes([65 + i % 26]) * nbytes
        s.sendall(payload)
        back = f.read(nbytes)
        s.close()
        if back != payload:
            raise OSError(f"sent {nbytes} bytes, got {len(back)} back")
        results[i] = (True, time.monotonic() - t0, greeting)
    except OSError as e:
        results[i] = (False, time.monotonic() - t0, str(e))


def test(host, port, n, nbytes):
    results = [None] * n
    threads = []
    for i in range(n):
        t = threading.Thread(target=one, args=(host, port, nbytes, results, i))
        t.start()
        threads.append(t)
        time.sleep(0.005)
    for t in threads:
        t.join()
    for i, (ok, took, text) in enumerate(results, start=1):
        print(f"conn {i:2}: {'ok    ' if ok else 'FAILED'} {took:6.3f}s  {text}")
    good = sum(1 for ok, _, _ in results if ok)
    slowest = max(took for _, took, _ in results)
    print(f"ok={good}/{n} slowest={slowest:.3f}")
    return 0 if good == n and slowest < LIMIT else 1


def main():
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "serve":
        return serve(a[1])
    if len(a) >= 3 and a[0] == "test":
        return test(a[1], int(a[2]), int(a[3]) if len(a) > 3 else 12, int(a[4]) if len(a) > 4 else 20000)
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main())
