# 6.2 TCP: handshake, options and the state machine

## Why this matters

Most of what crosses a network is TCP, and most of what goes wrong with it
is visible in two places: the first two packets of a connection, where the
ends agree on what they can do, and the socket's state, which says how far
the conversation has got. "Connection refused", "connection timed out" and
"connection reset by peer" are three different packets (or the absence of
one), and each points at a different culprit. A server that slowly runs out
of file descriptors usually shows a column of sockets in `CLOSE-WAIT`. A
link with a smaller MTU shows up as an unexpected MSS in a SYN-ACK. Reading
these directly from a capture and from `ss` is the skill this lab trains.

## Concepts

**A byte stream between two sockets.** TCP delivers bytes, in order,
exactly once, or tells you it could not. A connection is identified by four
numbers: source address and port, destination address and port. Each end
numbers the bytes it sends with a 32-bit **sequence number**; each segment
carries the number of its first byte, and an **acknowledgement number**
that says "I have everything before this byte; send this one next".

```
 0               16              31
+---------------+---------------+
|  source port  |   dest port   |
+-------------------------------+
|        sequence number        |
+-------------------------------+
|     acknowledgement number    |
+----+------+---+---------------+
|doff| rsvd |flg|    window     |
+----+------+---+---------------+
|   checksum    |  urgent ptr   |
+---------------+---------------+
|  options (0 to 40 bytes) ...  |
```

`doff` is the header length in 32-bit words (5 with no options). The flags
byte: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20 (and ECE,
CWR above them). tcpdump prints them as `[S]`, `[S.]` (the dot is ACK),
`[.]`, `[P.]`, `[F.]`, `[R]`, `[R.]`. The checksum is computed like UDP's,
with protocol 6 in the pseudo-header, and is never optional.

**The handshake** synchronises the two sequence numbers. Each side picks a
random initial sequence number (ISN); a SYN occupies one position in the
numbering although it carries no data, which is how it can be acknowledged:

```
client                              server
  SYN        seq=x           --->                  SYN-SENT
             <---   SYN-ACK  seq=y ack=x+1         SYN-RECV
  ACK        ack=y+1         --->                  ESTABLISHED
```

The ISN is random so that someone who cannot see the traffic cannot guess
it and inject data or a RST into the connection.

**Options are agreed in the SYNs.** Each is a kind byte, a length byte and
data:

| Kind | Name | Meaning |
|---|---|---|
| 2 | MSS | the largest segment (TCP payload) I am willing to receive |
| 3 | window scale | shift my window field left by this many bits |
| 4 | SACK permitted | you may tell me about data received beyond a hole |
| 8 | timestamps | every segment carries my clock and echoes yours |
| 1, 0 | NOP, end of list | padding |

Window scaling, SACK and timestamps are used only if *both* SYNs carry
them, and window scale cannot appear later: an end that missed the SYNs
(a firewall, a capture started late) cannot know the real window.

*MSS* is announced from the interface the route leaves by: MTU minus 40
(20 bytes IP, 20 bytes TCP), unless the route says otherwise (`advmss`).
Each side then sends segments no larger than what the other announced and
no larger than its own path allows. The two directions can differ. The MSS
describes only the two ends: a smaller MTU in the middle is invisible to
it, which is path-MTU discovery's job (lab 4.4).

*Window scale* exists because the window field has 16 bits and 64 kB of
unacknowledged data is not much on a fast path. Linux derives the shift
from the largest receive buffer the socket may grow to; 7 is common. The
window in a SYN itself is never scaled.

*Timestamps* cost 12 bytes in every segment (10 plus two NOPs), so with
them an MSS of 1460 leaves 1448 bytes of data per packet. They give exact
round-trip measurements and protection against sequence numbers wrapping.

**States.** `ss -tan` prints the state of every TCP socket:

| State | Meaning |
|---|---|
| `LISTEN` | waiting for SYNs |
| `SYN-SENT` | sent a SYN, no answer yet |
| `SYN-RECV` | answered a SYN, waiting for the final ACK |
| `ESTAB` | open in both directions |
| `FIN-WAIT-1` | I closed; my FIN is not yet acknowledged |
| `FIN-WAIT-2` | my FIN is acknowledged; the peer has not closed its side |
| `CLOSE-WAIT` | the peer closed; my application has not closed yet |
| `LAST-ACK` | both closed; waiting for the ACK of my FIN |
| `TIME-WAIT` | closed; lingering to absorb stragglers |

**Closing** is done per direction. A FIN says "I will send no more"; like a
SYN it occupies one sequence number and is acknowledged. The side that
closes first walks `FIN-WAIT-1` → `FIN-WAIT-2` → `TIME-WAIT`; the other
walks `CLOSE-WAIT` → `LAST-ACK` → gone.

`CLOSE-WAIT` lasts for as long as the application takes to call `close()`.
The kernel cannot do it for the program, so a socket stuck there is an
application bug: it never noticed the end-of-file, or it leaked the
descriptor.

`TIME-WAIT` lasts 60 seconds on Linux and belongs to the side that closed
first. It keeps the four-tuple reserved so that a delayed segment of the
old connection cannot be mistaken for part of a new one, and so that the
final ACK can be repeated if it was lost. It is why a restarted server may
fail to bind its port (lab 6.5).

**RST** ends a connection at once, without acknowledgement. A host sends
one when a segment arrives for a connection it does not have: a SYN to a
port with no listener (the client's `connect()` fails with `ECONNREFUSED`),
or data for a connection it has forgotten, for example after a reboot. An
application causes one by closing a socket that still has unread data in
its receive buffer, or by closing with `SO_LINGER` set to zero. The peer's
next `read()` fails with `ECONNRESET`, a `write()` with `EPIPE`.

No answer at all is the third case. The client retransmits its SYN, first
after one second, and gives up with `ETIMEDOUT` after `tcp_syn_retries` (6)
retransmissions. How the intervals grow differs between kernel versions;
step 7 of the lab lets you measure yours.

## In the kernel and in C

- `struct tcphdr` (`<netinet/tcp.h>`): `source`, `dest`, `seq`, `ack_seq`,
  the bitfields `doff`, `fin`, `syn`, `rst`, `psh`, `ack`, `urg`, `ece`,
  `cwr`, then `window`, `check`, `urg_ptr`.
- States are `sk->sk_state`, an enum in `include/net/tcp_states.h`:
  `TCP_ESTABLISHED` 1, `TCP_SYN_SENT` 2, `TCP_SYN_RECV` 3, `TCP_FIN_WAIT1`
  4, `TCP_FIN_WAIT2` 5, `TCP_TIME_WAIT` 6, `TCP_CLOSE` 7, `TCP_CLOSE_WAIT`
  8, `TCP_LAST_ACK` 9, `TCP_LISTEN` 10, `TCP_CLOSING` 11. `ss` reads them
  over a `NETLINK_SOCK_DIAG` socket; a program can read its own with
  `getsockopt(TCP_INFO)` (`struct tcp_info`, field `tcpi_state`).
- Active open: `connect()` → `tcp_v4_connect()` chooses the source port and
  ISN and calls `tcp_connect()`, which builds the SYN; the options are
  chosen in `tcp_syn_options()`. The announced MSS comes from
  `tcp_advertise_mss()`, which reads the route's `advmss` metric
  (`dst_metric_advmss()`), by default the device MTU minus 40.
- Passive open: every segment enters at `tcp_v4_rcv()`. A SYN for a
  listening socket goes to `tcp_conn_request()`, which does not create a
  socket yet but a small `struct request_sock`, and sends the SYN-ACK. The
  final ACK is matched in `tcp_check_req()`; only then does
  `tcp_v4_syn_recv_sock()` create the full socket and queue it for
  `accept()`. A SYN for a port with no socket ends in `tcp_v4_send_reset()`.
- Everything outside the established fast path is handled in
  `tcp_rcv_state_process()` (`net/ipv4/tcp_input.c`), a switch on
  `sk_state` that is the state diagram in code. Options are parsed by
  `tcp_parse_options()`.
- `close()` → `tcp_close()`: if unread data remains, send a RST
  (`tcp_send_active_reset()`), otherwise a FIN. `tcp_time_wait()` replaces
  the socket by a much smaller `struct inet_timewait_sock` for
  `TCP_TIMEWAIT_LEN`, which is 60 seconds and not a sysctl.
  `net.ipv4.tcp_fin_timeout` is something else: how long a socket that the
  application has already closed may wait in `FIN-WAIT-2` for the peer's
  FIN.
- Per-socket knobs: `TCP_MAXSEG` (lower the MSS), `SO_LINGER`,
  `shutdown(fd, SHUT_WR)` to send a FIN and keep reading. System-wide:
  `net.ipv4.tcp_timestamps`, `tcp_window_scaling`, `tcp_sack`,
  `tcp_syn_retries`, `tcp_synack_retries`.
- In a disassembler: errno after a failed `connect()` or `read()` tells the
  three endings apart: 111 `ECONNREFUSED`, 110 `ETIMEDOUT`, 104
  `ECONNRESET`, 32 `EPIPE`. Code that builds or matches segments compares
  the byte at offset 13 of the TCP header with 0x02, 0x12, 0x10, 0x14
  (RST+ACK), 0x18 (PSH+ACK), 0x11 (FIN+ACK). In a hex dump of a SYN,
  `02 04 05 b4` is "MSS 1460", `04 02` SACK permitted, `08 0a` followed by
  eight bytes the timestamps, `01 03 03 07` a NOP and window scale 7.

## Lab

```
 h1 .2 ---------- .1 r1 .1 ---------- .2 srv
     10.6.2.0/24          10.6.20.0/24
                      (a link with a smaller MTU)
```

srv has five TCP ports to investigate; `netlab status` lists them. Four
have a service behind them, each behaving differently once you connect.
bash can open a TCP connection without any tool:

```
exec 3<>/dev/tcp/10.6.20.2/PORT      # connect (fd 3)
read -t 2 line <&3; echo "$line"     # read one line, wait at most 2 s
echo hello >&3                       # send
exec 3>&-                            # close
```

Keep `tcpdump -lni eth0 -v tcp` running on h1 in a second shell, and look at
`ss -tan` on h1 and on srv after every step.

1. Connect to each of the five ports. For each, write down what the
   handshake looked like, whether a greeting arrived, who sent the first
   FIN or RST, and the socket states on both ends before and after you
   close. `netlab check` asks which port is which.
2. In the SYN and SYN-ACK of one connection, read the options. Which MSS
   does h1 announce, which does srv, and why do they differ? Note srv's
   value and its window scale: the check asks for both as they were when
   the lab started.
3. On the port whose service never closes: close your side and compare
   `ss -tano` on h1 and on srv. Which side is waiting for what? What does
   the timer on h1's socket count down to?
4. On a port where you close first, find your socket in `TIME-WAIT`
   afterwards with `ss -tano`. Then find one where srv ended up in
   `TIME-WAIT` instead.
5. **Checked task.** Make h1 stop offering timestamps. Look at a new SYN
   and the SYN-ACK: srv's kernel still supports them, so why does its
   SYN-ACK no longer carry the option?
6. **Checked task.** Make srv tell its clients to send segments of at most
   1000 bytes, without changing any MTU. (A route can carry the value.)
   Check the SYN-ACK, then send srv a few kilobytes on the echoing port and
   look at the segment sizes h1 uses.
7. See a connection attempt die of silence. On srv,
   `ip route add blackhole 10.6.2.0/24` makes it unable to answer h1. Time
   a connect from h1 (`time bash -c 'exec 3<>/dev/tcp/10.6.20.2/PORT'`),
   interrupt it after ten seconds, and read the timing of the SYNs in
   tcpdump. Remove the route again with `ip route del blackhole
   10.6.2.0/24`.

Then run `netlab check`.

## Review questions

<details><summary>Three clients fail to connect to three servers: "connection refused", "connection timed out", "no route to host". What arrived at each client?</summary>

Refused: a RST in answer to the SYN. The server host is up and reachable
and has no listener on that port (or a firewall forged the RST). Timed out:
nothing; the SYNs or the SYN-ACKs are being dropped somewhere, or the host
is down behind a router that stays quiet. No route to host: an ICMP
destination unreachable, typically from the last router after ARP for the
server failed, or from a firewall that rejects with ICMP.
</details>

<details><summary>A server has thousands of sockets in CLOSE-WAIT. Whose fault is it, and why can the kernel not clean them up?</summary>

The server application's. `CLOSE-WAIT` means the peer has sent FIN and the
local program has not called `close()`. The connection is still usable in
the other direction (the program might want to send a reply), so the kernel
must keep it. The usual causes are a program that does not handle `read()`
returning 0, or one that forgot the descriptor. The sockets stay until the
process closes them or exits.
</details>

<details><summary>Why does the side that closes first have to sit in TIME-WAIT, and why is that usually the client?</summary>

Its final ACK may be lost; the peer would then repeat its FIN, and someone
must still be there to answer. And any delayed segment of the old
connection must die before the same four-tuple is reused, or it could land
in a new connection as valid data. The state is cheap for clients, whose
port is ephemeral and different next time. A busy server that closes first
accumulates one entry per connection for a minute each, which is one reason
protocols are designed so that clients close first.
</details>

<details><summary>A capture started in the middle of a connection shows a window of 501. How many bytes is that?</summary>

Unknown. The window field is shifted left by the scale the sender announced
in its SYN, and that SYN is not in the capture. With scale 7 it is 64128
bytes, with scale 0 it is 501. Analysis tools mark such connections as
"window scale unknown", and middleboxes that track windows without having
seen the handshake make the same guess, sometimes wrongly.
</details>

<details><summary>h1 announces MSS 1460 and srv 1360. How large are the segments each sends, and what would happen if a link in the middle had MTU 1200?</summary>

h1 sends at most 1360 bytes of TCP payload per segment (less 12 if
timestamps are on), because that is what srv said it can receive. srv could
send up to 1460 but its own interface limits it to 1360 as well. A 1200-byte
link in the middle is known to neither end: full-sized packets with DF set
would be dropped there, the router would send "fragmentation needed", and
the sender would lower its path MTU. If those ICMP messages are filtered,
the connection opens, small exchanges work, and it hangs at the first large
transfer (lab 4.4).
</details>

## Going deeper

- RFC 9293 (TCP, the 2022 revision of RFC 793; section 3.3.2 has the state
  diagram), RFC 7323 (window scale and timestamps), RFC 2018 (SACK),
  RFC 6528 (choosing initial sequence numbers)
- `man 7 tcp`, `man 8 ss` (`-o` timers, `-i` internal TCP information)
- `include/net/tcp_states.h`, `net/ipv4/tcp_input.c`
  (`tcp_rcv_state_process`, `tcp_conn_request`, `tcp_parse_options`),
  `net/ipv4/tcp_output.c` (`tcp_connect`, `tcp_syn_options`),
  `net/ipv4/tcp_minisocks.c` (`tcp_time_wait`, `tcp_check_req`)
- `Documentation/networking/ip-sysctl.rst`, the `tcp_*` entries
- W. Richard Stevens, *TCP/IP Illustrated, Volume 1*, the chapters on
  connection management
