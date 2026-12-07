#!/usr/bin/env python3
"""A TCP service for labs that need a bulk transfer, and a client for it.

    xfer.py serve [SIZE]        run the service (inside a namespace)
    xfer.py get HOST [SIZE]     download: prints the number of bytes received
    xfer.py put HOST [SIZE]     upload: prints the number of bytes the server got

Port 9000 sends SIZE bytes to whoever connects, then closes.
Port 9001 reads SIZE bytes, answers "received <n> bytes", then closes.
Both are plain enough to use from bash, with no client at all:

    timeout 5 cat </dev/tcp/HOST/9000 | wc -c
"""
import socket
import sys
import threading

SIZE = 300000
DOWN_PORT, UP_PORT = 9000, 9001
TIMEOUT = 6


def recv_n(sock, n):
    got = 0
    while got < n:
        data = sock.recv(min(65536, n - got))
        if not data:
            break
        got += len(data)
    return got


def serve_down(conn, size):
    conn.sendall(b"d" * size)


def serve_up(conn, size):
    got = recv_n(conn, size)
    conn.sendall(f"received {got} bytes\n".encode())


def listener(port, handler, size):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)

    def one(conn):
        try:
            conn.settimeout(60)
            handler(conn, size)
        except OSError:
            pass
        finally:
            conn.close()

    while True:
        conn, _ = s.accept()
        threading.Thread(target=one, args=(conn,), daemon=True).start()


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "serve":
        size = int(sys.argv[2]) if len(sys.argv) > 2 else SIZE
        threading.Thread(target=listener, args=(DOWN_PORT, serve_down, size), daemon=True).start()
        listener(UP_PORT, serve_up, size)
    elif mode in ("get", "put"):
        host = sys.argv[2]
        size = int(sys.argv[3]) if len(sys.argv) > 3 else SIZE
        try:
            s = socket.create_connection((host, DOWN_PORT if mode == "get" else UP_PORT), timeout=TIMEOUT)
            s.settimeout(TIMEOUT)
            if mode == "get":
                print(recv_n(s, size))
            else:
                s.sendall(b"u" * size)
                reply = s.recv(100).decode().split()
                print(reply[1] if len(reply) > 1 else 0)
        except OSError as e:
            print(f"0 ({e})")
            return 1
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
