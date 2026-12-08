# 6.3 Writing a SYN scanner

## Why this matters

"Which ports are open on this machine?" is the first question in any
network inventory, audit or incident, and every tool that answers it leans
on one fact from lab 6.2: a TCP stack must react to a SYN, and how it
reacts tells you what is behind the port. A listener answers one way, an
empty port another, and a firewall that swallows the packet a third. The
half-open ("SYN") scan reads that answer and stops, without ever opening a
connection.

Knowing how this works matters on both sides. When you scan your own
devices you need to know what "filtered" does and does not prove. When you
defend a device you need to recognise the pattern in a capture, and to know
what an unanswered SYN costs the machine that received it, because the same
half-finished handshake, sent in bulk, is the SYN flood.

Scan what is yours or what you have written permission to test. In this
lab the target is a namespace on your own machine.

## Concepts

**Three answers to a SYN.** From lab 6.2:

| What comes back | Flags byte | Port is | Why |
|---|---|---|---|
| SYN-ACK | 0x12 | open | a listening socket accepted the SYN |
| RST (with ACK) | 0x14 | closed | the host is there, no socket is bound |
| nothing | | filtered | the SYN or the answer was discarded on the way |
| ICMP destination unreachable | | filtered | a firewall rejected it and said so |

A closed port and a filtered port are different findings. A RST proves the
host is up and reachable and simply has nothing there. Silence proves
nothing about the host; it says something between you and the port is
discarding packets, or the packet was lost, or the host is down.

**A full connection versus half of one.** The ordinary way to test a port
is `connect()`: the kernel sends the SYN, completes the handshake when the
SYN-ACK arrives, and the application closes again. That is a *connect
scan*. It needs no privileges and it is honest, but it finishes the
handshake, so the server's `accept()` returns, the service runs, and
whatever it logs about new connections gets logged.

A *SYN scan* sends the SYN and, having seen the answer, does not send the
ACK. The connection never reaches the application on the other side: there
is nothing for `accept()` to return. This requires building the SYN
oneself, because the kernel's `connect()` always finishes what it starts.

**What the scanned host is left with.** A listener that has answered a SYN
holds a small record of the half-open connection and waits for the ACK. If
none comes it retransmits the SYN-ACK, `tcp_synack_retries` times (5), with
growing intervals, and then forgets it. While it lasts, `ss -tan state
syn-recv` shows the entry. A half-open connection is ended early by a RST
from the other side.

**What the scanning host's kernel does.** A SYN-ACK arriving for a
connection the kernel never opened is, to that kernel, a segment for a
connection that does not exist, and the rule for those is to answer with a
RST (lab 6.2). So unless something prevents it, the machine that sent a
hand-made SYN tears down the half-open connection by itself a moment
later, and the trace on the server is: SYN in, SYN-ACK out, RST in.

**SYN floods and SYN cookies.** The record a listener keeps per half-open
connection is the weak point the SYN flood attacks: send SYNs from forged
addresses that will never answer, faster than the records expire, and the
queue for new connections fills. Linux bounds the number of half-open
connections per listener by the listener's backlog and, when the bound is
reached, switches to **SYN cookies** (`net.ipv4.tcp_syncookies`, on by
default): it stops keeping a record at all and encodes what it would have
remembered, including a coarse form of the client's MSS, into the initial
sequence number of its SYN-ACK. A genuine client returns that number plus
one in its ACK, and the server reconstructs the connection from it. The
cost is that options with no room in the cookie are lost for such
connections.

**What "filtered" looks like from outside.** Three different things
produce silence, and a single probe cannot tell them apart:

- a firewall drops the SYN (the most common),
- the host answers but the answer is dropped on the way back,
- the probe or the answer was lost.

This lab's "filtered" ports are of the second kind: srv would answer, but a
policy-routing rule on srv discards its replies for those ports. From h1
the result is identical to a firewall in front. Because loss looks the
same, scanners send a probe again before believing in silence, and limit
their rate so as not to cause the loss themselves.

Firewalls that *reject* instead of drop answer with ICMP destination
unreachable (often code 13, "communication administratively prohibited")
or with a forged RST. A forged RST makes a filtered port look closed.

**Timing.** An open or closed port answers within one round trip. A
filtered one costs a full timeout. A scan that waits for each port in turn
is therefore slow exactly where the answers are least informative, and one
that sends everything at once can overrun the path or a rate limit and
turn open ports into "filtered" ones. Every scanner is a compromise
between the two.

**How it looks to a defender.** In a capture: one source, many destination
ports in a short time, SYNs that are never followed by an ACK, and RSTs
from the client right after each SYN-ACK. On the host: nothing in the
application's log (it never saw a connection), which is the point of the
technique and the reason network-level monitoring exists.

## In the kernel and in C

- A SYN for a listening socket reaches `tcp_conn_request()`
  (`net/ipv4/tcp_input.c`). It allocates a `struct request_sock`, records
  the client's options and ISN, sends the SYN-ACK and arms a timer for its
  retransmission. No `struct sock` exists yet for the connection. The
  request is found again through the same hash table as established
  connections, in state `TCP_NEW_SYN_RECV` (which `ss` prints as
  `SYN-RECV`).
- The final ACK is validated in `tcp_check_req()`
  (`net/ipv4/tcp_minisocks.c`); only then is the full socket created and
  placed on the accept queue. A RST for a half-open request removes it.
- Limits: the number of half-open requests per listener is checked in
  `inet_csk_reqsk_queue_is_full()` against the listen backlog; the backlog
  passed to `listen()` is capped by `net.core.somaxconn`.
  `net.ipv4.tcp_max_syn_backlog` matters when cookies are off. When the queue is
  full, `tcp_syn_flood_action()` decides between cookies and dropping, and
  logs "Possible SYN flooding on port ..." once.
- Cookies are built by `cookie_v4_init_sequence()` and checked by
  `cookie_v4_check()` (`net/ipv4/syncookies.c`). Counters:
  `TcpExtSyncookiesSent`, `TcpExtSyncookiesRecv`, `TcpExtSyncookiesFailed`,
  and `TcpExtTCPReqQFullDoCookies` / `TcpExtTCPReqQFullDrop`.
- A segment for which no socket is found ends in `tcp_v4_send_reset()`.
  The RST it builds follows a fixed rule: if the offending segment had ACK
  set, the RST's sequence number is that acknowledgement number and it
  carries no ACK; otherwise its sequence number is 0 and it acknowledges
  the segment (flags 0x14). That is why the answer from a closed port is
  `[R.]` with `seq 0`, and the RST that follows an unexpected SYN-ACK is a
  plain `[R]`. `TcpOutRsts` counts them.
- The retransmitted SYN-ACKs count in `TcpRetransSegs` and
  `TcpExtTCPSynRetrans`.
- What you need for a program that sends its own TCP segments was built in
  earlier labs: a raw socket and hand-made IP headers in lab 4.2, the
  pseudo-header checksum in lab 6.1 (protocol 6 instead of 17, over the
  whole TCP header and options), `struct tcphdr` and the flag values in
  lab 6.2. A raw socket for protocol 6 receives a copy of every TCP segment
  the host receives, as the raw UDP socket did in lab 6.1.
- In a disassembler, a tool that sends hand-made SYNs shows
  `socket(2, 3, 6)` (`AF_INET`, `SOCK_RAW`, `IPPROTO_TCP`), usually
  `setsockopt(fd, 0, 3, ...)` (`IP_HDRINCL`), the constant 0x02 stored at
  offset 13 of a 20-byte header, and a comparison of received bytes at the
  same offset against 0x12 and a mask for 0x04. A connect scanner shows
  only non-blocking `connect()` calls in a loop and `getsockopt(SO_ERROR)`.

## Lab

```
 h1 .2 ---------- .1 r1 .1 ---------- .2 srv
     10.6.3.0/24          10.6.30.0/24
```

srv has a range of 24 consecutive TCP ports for you to classify;
`netlab status` prints the range. Some have a listener, most have none,
and for a few srv's answers are discarded before they leave it.

1. Start with ordinary connections. With `tcpdump -lni eth0 tcp` running on
   srv, connect from h1 to several ports in the range with
   `exec 3<>/dev/tcp/10.6.30.2/PORT` (and `exec 3>&-` to close). Find one
   port of each kind and write down exactly what srv receives and sends
   for each. How long does bash take to give up on a filtered port?
2. For a filtered port, compare the capture on srv's eth0 with what
   `nstat -az TcpOutRsts` on srv says before and after. Does srv believe
   it answered? Find the reason with `ip rule show` on srv.
3. Look at a half-open connection from the server's side. On r1,
   `ip route add blackhole 10.6.3.2/32` discards everything on its way
   back to h1. Connect from h1 to an open port, and while bash hangs, run
   `ss -tano state syn-recv` on srv and watch its tcpdump. How often does
   srv repeat the SYN-ACK, and at what intervals? Interrupt bash and remove
   the route: `ip route del blackhole 10.6.3.2/32`.
4. `nstat -az | grep -i -e syncookies -e ReqQFull` on srv shows the
   counters that move when the queue of half-open connections overflows.
   They should all be 0 here. Lab 6.6 makes one of them move.
5. **Write `synscan`.** `synscan.c` is only a frame: it reads the command
   line and has the output format. Its header comment states what
   `netlab check` expects of the program on stdout and on the wire. Build
   with `make` and run

   ```
   netlab sh h1 ./bin/synscan 10.6.30.2 FIRST LAST
   ```

   Compare its findings with what you found by hand in step 1, and watch
   it in tcpdump on srv: every port should show a SYN, and no connection
   should ever be completed.
6. While your program runs, capture on h1 as well. For each open port,
   which packets does h1 send that your program did not build? Decide
   whether you want them.

This lab has no reference solution in `solutions/`: the program is yours
from the first line. `netlab selftest` reports the lab as "no reference
solution" until one exists. Once your `synscan.c` passes `netlab check`,
copying it to `solutions/06-transport/03-synscan/` gives the lab full
selftest coverage.

Then run `netlab check`.

## Review questions

<details><summary>A scan reports port 22 open, port 23 closed and port 8080 filtered. What do you know about the host and the path?</summary>

The host is up, reachable, and has a listener on 22. On 23 nothing listens,
and nothing between you and the host interferes with that port, since the
host's own RST came back (assuming no firewall forged it). About 8080 you
know only that no answer arrived: a firewall may be dropping the probe or
the reply, on the host or anywhere on the path, or packets were lost. A
service may well be listening there.
</details>

<details><summary>Why does a half-open scan usually leave no entry in the service's own log, and where can it be seen instead?</summary>

The service learns about a connection when `accept()` returns it, and the
kernel queues a connection for `accept()` only after the third packet of
the handshake. A scan that never sends that ACK never produces a
connection, so the application has nothing to log. It is visible below the
application: in a packet capture, in firewall or flow logs (a SYN followed
by a RST from the same client, repeated across ports), and briefly in
`ss -tan state syn-recv`.
</details>

<details><summary>A server under SYN flood keeps accepting real clients thanks to SYN cookies. What do those clients lose?</summary>

The server keeps no record of the handshake, so everything it would have
remembered must fit in the 32-bit sequence number it sends. The client's
MSS survives only as one of a few table values, and options the server
cannot reconstruct are not used for that connection. With timestamps
enabled, Linux hides a few more bits (window scale, SACK) in the timestamp
value; without them, such connections run without window scaling and SACK.
They work, somewhat slower. That is a good trade against not working.
</details>

<details><summary>A scan of a device across a slow link reports thirty ports as filtered. A second, slower scan reports them closed. Explain.</summary>

"Filtered" means "no answer within the time I waited". The first scan sent
its probes faster than the path or the device could handle: probes or RSTs
were dropped in a queue, or the device limits how many RSTs it sends per
second, as many embedded stacks and the BSDs do.
Unanswered probes were classified as filtered. Sending more slowly, or
repeating unanswered probes, lets the RSTs through. Silence is evidence
about the measurement as much as about the target.
</details>

<details><summary>Your machine sends a hand-made SYN and receives the SYN-ACK. Without any further code of yours, what happens next, and who does it?</summary>

Your own kernel's TCP input receives the SYN-ACK too, finds no socket for
that four-tuple, and answers with a RST, exactly as it would for any stray
segment. The server drops the half-open connection on receiving it. The
program built one packet; the kernel on its own machine contributed the
second.
</details>

## Going deeper

- RFC 9293 section 3.5.2 (reset generation) and 3.10.7 (segment arrives);
  RFC 4987 (TCP SYN flooding attacks and common mitigations)
- `net/ipv4/tcp_input.c` (`tcp_conn_request`, `tcp_syn_flood_action`),
  `net/ipv4/syncookies.c`, `net/ipv4/tcp_ipv4.c` (`tcp_v4_send_reset`)
- `Documentation/networking/ip-sysctl.rst`: `tcp_syncookies`,
  `tcp_max_syn_backlog`, `tcp_synack_retries`, `somaxconn`
- The nmap documentation, "Port Scanning Techniques" (`-sS` is the
  half-open scan, `-sT` the connect scan) and "Port Scanning Basics" for
  the six port states it distinguishes. Run nmap against srv and compare
  its report and its packets with your own.
- `man 7 raw`, `man 7 packet`
