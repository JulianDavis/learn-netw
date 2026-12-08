#!/usr/bin/env python3
"""Reopen the terminal, then run a command:  ttyexec.py CMD [ARG...]

`netlab sh` runs this inside `ip netns exec`, which gives the command a mount
namespace of its own. The terminal on stdin, stdout and stderr was opened
outside that namespace, through a mount this one cannot reach. Most programs
never notice. One confined by AppArmor does: the profile is a list of path
names, the kernel cannot build a name for such a descriptor ("Failed name
lookup - disconnected path" in the kernel log), and the access is refused.
For tcpdump on Debian the refused call is the fstat() by which stdio finds
out that stdout is a terminal, so its output stayed in a block buffer until
it exited.

Opening the same terminal again by name, from inside the namespace, yields
descriptors that do have a path here. Descriptors that are not terminals
(pipes, files) are left as they are.
"""
import errno
import os
import sys


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for fd in (0, 1, 2):
        try:
            if not os.isatty(fd):
                continue
            new = os.open(os.ttyname(fd), os.O_RDWR | os.O_NOCTTY)
        except OSError:
            continue                # keep what we were given
        os.dup2(new, fd)
        os.close(new)
    try:
        os.execvp(sys.argv[1], sys.argv[1:])
    except OSError as e:
        print(f"netlab sh: {sys.argv[1]}: {e.strerror}", file=sys.stderr)
        sys.exit(127 if e.errno == errno.ENOENT else 126)


if __name__ == "__main__":
    main()
