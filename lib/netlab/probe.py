#!/usr/bin/env python3
"""One connection attempt or one datagram, with the outcome on one line.

    probe.py tcp HOST PORT [TIMEOUT] [SOURCE_PORT]
        Connect, read what the service says first, close. HOST is an IPv4
        or IPv6 address. Prints one of
            open <first line received>
            refused         (a RST came back)
            unreachable     (an ICMP error came back)
            timeout         (nothing came back)

    probe.py udp HOST PORT TEXT [TIMEOUT] [SOURCE_PORT]
        Send TEXT, wait for one datagram. Prints one of
            reply <address it came from> <its text>
            refused         (ICMP port unreachable)
            unreachable
            timeout

Exit status 0 for `open` and `reply`, 1 otherwise.
"""
import errno
import socket
import sys


def main():
    a = sys.argv[1:]
    if len(a) < 3 or a[0] not in ("tcp", "udp") or (a[0] == "udp" and len(a) < 4):
        sys.exit(__doc__)
    rest = a[3:] if a[0] == "tcp" else a[4:]
    timeout = float(rest[0]) if rest else 2.0
    sport = int(rest[1]) if len(rest) > 1 else 0
    v6 = ":" in a[1]
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM if a[0] == "tcp" else socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    try:
        if sport:
            s.bind(("::" if v6 else "0.0.0.0", sport))
        s.connect((a[1], int(a[2])))
        if a[0] == "tcp":
            try:
                first = s.recv(200).decode(errors="replace").strip()
            except socket.timeout:
                first = ""
            print(f"open {first}".rstrip())
        else:
            s.send(a[3].encode())
            data = s.recv(2000)
            print(f"reply {s.getpeername()[0]} {data.decode(errors='replace').strip()}")
        return 0
    except socket.timeout:
        print("timeout")
    except ConnectionRefusedError:
        print("refused")
    except OSError as e:
        print("unreachable" if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH) else f"error {e}")
    finally:
        s.close()
    return 1


if __name__ == "__main__":
    sys.exit(main())
