#!/usr/bin/env python3
"""Clients that exercise an echo server. Each prints "ok" or a reason and
exits 0 or 1.

    echotest.py basic HOST PORT          one message, echoed within 2 s
    echotest.py many HOST PORT [N]       N clients at once, next to one that
                                         connects and stays silent
    echotest.py big HOST PORT [BYTES]    send BYTES without reading, half-close,
                                         then read everything back; a second
                                         client must be served in the meantime
    echotest.py rst HOST PORT            send, then abort the connection with
                                         a RST; the server must survive
    echotest.py hold HOST PORT SECONDS   connect and keep the connection open
"""
import hashlib
import os
import socket
import struct
import sys
import threading
import time


def connect(host, port, timeout=3):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    return s


def read_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def echo_once(host, port, msg, timeout=2):
    s = connect(host, port, timeout)
    try:
        s.sendall(msg)
        back = read_exact(s, len(msg))
    finally:
        s.close()
    if back != msg:
        raise OSError(f"sent {msg[:30]!r}, got {back[:30]!r} back")


def basic(host, port):
    echo_once(host, port, b"hello, echod\n")


def many(host, port, n=40):
    idle = connect(host, port)      # says nothing for the whole test
    errors = []

    def one(i):
        try:
            echo_once(host, port, f"client {i} of {n}\n".encode() * 20)
        except OSError as e:
            errors.append(f"client {i}: {e}")
    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    idle.close()
    if errors:
        raise OSError(f"{len(errors)} of {n} clients failed; first: {errors[0]}")


def big(host, port, nbytes=2_000_000):
    payload = os.urandom(nbytes)
    s = connect(host, port, timeout=10)
    err = []

    def send():
        try:
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)      # FIN: "that was all"
        except OSError as e:
            err.append(e)
    t = threading.Thread(target=send)
    t.start()
    # We are not reading yet, so the server cannot write to us for long. It
    # must go on serving others in the meantime.
    time.sleep(0.3)
    try:
        echo_once(host, port, b"while the big client is stuck\n", timeout=1)
    except OSError as e:
        raise OSError(f"a second client was not served while the first one was not reading: {e}")
    h, got = hashlib.sha256(), 0
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        h.update(chunk)
        got += len(chunk)
    t.join()
    s.close()
    if err:
        raise OSError(f"sending failed: {err[0]}")
    if got != nbytes or h.digest() != hashlib.sha256(payload).digest():
        raise OSError(f"sent {nbytes} bytes, got {got} back" + ("" if got != nbytes else ", with different content"))


def rst(host, port):
    for _ in range(5):
        s = connect(host, port)
        s.sendall(b"x" * 200_000)       # the server now has plenty to write back
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()                       # with a zero linger time, close() sends RST
    time.sleep(0.3)
    try:
        basic(host, port)
    except OSError as e:
        raise OSError(f"after clients aborted their connections the server no longer answers: {e}")


def hold(host, port, seconds):
    s = connect(host, port)
    print("ok", flush=True)
    time.sleep(float(seconds))
    s.close()


def main():
    a = sys.argv[1:]
    tests = {"basic": basic, "many": many, "big": big, "rst": rst, "hold": hold}
    if len(a) < 3 or a[0] not in tests:
        sys.exit(__doc__)
    extra = [a[3]] if a[0] == "hold" else [int(x) for x in a[3:4]]
    try:
        tests[a[0]](a[1], int(a[2]), *extra)
    except OSError as e:
        print(f"FAIL: {e}")
        return 1
    if a[0] != "hold":
        print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
