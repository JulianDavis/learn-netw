# 4.3 TTL and writing traceroute

## Why this matters

`traceroute` is the only tool that shows you the routers between two hosts, and
it does it with a trick: it sends packets that are meant to die on the way, and
reads the death notices. Understanding the trick tells you what its output
really means, which is less than it appears: each line is one router's opinion,
delivered by ICMP, about a packet that may have taken a different path from the
one before it. For reverse engineering, the technique of setting a per-packet
TTL and parsing the packet quoted in an ICMP error turns up in scanners,
NAT-traversal code and firewall-mapping tools.

## Concepts

**TTL.** Byte 8 of the IPv4 header is the time to live. The sender sets it (64
on Linux, `net.ipv4.ip_default_ttl`; 128 on Windows; 255 on much network
equipment) and every router that forwards the packet subtracts one. A router
that would have to forward a packet whose TTL is 1 or 0 drops it instead and
sends the source an ICMP **time exceeded** message (type 11, code 0). The
field exists so that a packet caught in a routing loop dies instead of circling
forever. Ethernet has no equivalent, which is why a layer-2 loop is so much
worse (lab 2.4).

Two side effects are worth knowing. The TTL of a packet you receive tells you
how many routers it crossed, if you can guess where it started: a reply
arriving with TTL 61 most likely started at 64 and crossed three. And because
operating systems start at different values, the TTL is a cheap fingerprint of
what kind of machine answered.

**The traceroute trick.** Send a packet to the destination with TTL 1. The
first router drops it and reports time exceeded, and the source address of that
report is the first router. Send another with TTL 2 to find the second router,
and so on. When the TTL is finally large enough the packet arrives, and
something different comes back, which is how the program knows to stop.

What "something different" is depends on the probe:

| Probe | Sent by | The destination answers with |
|---|---|---|
| UDP to an unused high port (33434 and up) | classic Unix `traceroute` | ICMP port unreachable (3/3) |
| ICMP echo request | Windows `tracert`, `traceroute -I` | echo reply |
| TCP SYN to a real port | `traceroute -T`, `tcptraceroute` | SYN-ACK or RST |

They exist because firewalls treat them differently: a network that drops
stray UDP may pass a SYN to port 443.

**Matching the answer to the probe.** The ICMP error does not come back to the
UDP socket that sent the probe; it is an ICMP packet, and a program sees it on
a raw ICMP socket, along with every other ICMP packet the host receives. To
recognise its own, the program reads the packet quoted inside the error
(lab 4.2): outer IP header, ICMP header, then the IP header of the probe and
the first 8 bytes behind it, which are the probe's UDP header. Classic
traceroute puts a different destination port on each probe, so the quoted
destination port says which TTL this answer belongs to and the quoted source
port says the probe was this program's.

```
 outer IP header     | ICMP header | quoted IP header   | quoted UDP header
 src = the router    | type 11     | src = us, dst =    | sport = ours
 dst = us            | code 0      | the destination    | dport = 33434 + ttl
 20 bytes (ihl * 4)  | 8 bytes     | 20 bytes (ihl * 4) | 8 bytes
```

**Which address answers.** A router has several addresses. A Linux router
sends the error from the address of the interface the error leaves by, which on
a simple path is the interface the probe came in on. (The sysctl
`icmp_errors_use_inbound_ifaddr` forces the inbound interface's address.) So a
trace shows the near-side address of each router, and when the forward and
return paths differ it can show an address that is not on the forward path at
all.

**Reading the output honestly.**

- `*` means no answer arrived in time. The router may rate-limit ICMP errors,
  filter them, or not generate them. It says nothing about whether the router
  forwards traffic, and a row of stars followed by a normal hop is harmless.
- Each line is a separate probe. With load balancing, consecutive probes can
  take different paths, and the list of hops may not be any real path.
- The reported time includes the router generating an ICMP error, which
  routers do slowly and at low priority. A slow middle hop followed by fast
  later ones is not a slow link.
- The return path is invisible. The trace shows where your packets go, not
  where the answers come from.

**Reading errors without a raw socket.** Linux has a second way to learn about
ICMP errors: set `IP_RECVERR` on the UDP socket, and errors caused by that
socket's own packets are queued on it. `recvmsg()` with `MSG_ERRQUEUE` returns
a `struct sock_extended_err` (origin `SO_EE_ORIGIN_ICMP`, the type and code)
plus the address of the node that sent the error. The kernel has already done
the matching, and no privilege is needed. `tracepath` works this way.

## In the kernel and in C

- `ip_forward()` (`net/ipv4/ip_forward.c`) is where forwarded packets age:
  a packet with `ttl <= 1` goes to `icmp_send(skb, ICMP_TIME_EXCEEDED,
  ICMP_EXC_TTL, 0)`. Otherwise `ip_decrease_ttl()` subtracts one and patches
  the header checksum incrementally (RFC 1624) rather than recomputing it.
  Packets addressed to the router itself are not forwarded, so their TTL is
  not checked: a packet arriving with TTL 1 is delivered.
- When an ICMP error arrives, `icmp_unreach()` and `icmp_socket_deliver()`
  look at the quoted header's protocol and call that protocol's error handler
  (`udp_err()`, `tcp_v4_err()`), which finds the socket from the quoted
  addresses and ports. That is the path behind `IP_RECVERR`, and behind a
  connected UDP socket getting `ECONNREFUSED` after a port unreachable.
- The per-socket TTL is `setsockopt(fd, IPPROTO_IP, IP_TTL, &int, 4)`. It
  applies to every packet sent afterwards, so traceroute sets it before each
  probe.
- In a disassembler: `setsockopt(fd, 0, 2, ...)` in a loop with an incrementing
  value is a TTL sweep (`IPPROTO_IP` is 0, `IP_TTL` is 2). `0x829a` is 33434.
  Two sockets, one `(2, 2, 17)` and one `(2, 3, 1)`, used send-on-one,
  receive-on-the-other, is this technique. A compare of a received byte with
  `11` (`0x0b`) is "time exceeded"; `setsockopt(fd, 0, 11, ...)` is
  `IP_RECVERR`, the other way of doing it.

## Lab

```
 h1 ---------- r1 ---------- r2 ---------- r3 ---------- h2
   10.4.3.0/24   10.4.31.0/30  10.4.32.0/30  10.4.33.0/24
 .2          .1    .1      .2    .1      .2    .1          .2
```

Routing is already in place in both directions.

1. See the mechanism by hand. Capture on h1 (`tcpdump -l -n -v -i eth0 icmp`) and
   run `ping -c 1 -t 1 10.4.33.2`, then `-t 2`, `-t 3`, `-t 4`. Which node
   answers each time, and from which address? What TTL do those answers carry
   when they reach h1, and why does it shrink?
2. In the `-v` output of one time-exceeded message, find the quoted packet.
   How long is the ICMP error in total, and how much of your ping was quoted?
3. **Write `minitrace`.** `minitrace.c` has both sockets open and the UDP
   socket bound. Implement sending a probe with a given TTL and the receive
   loop that walks the four headers in the diagram above. Check lengths as you
   go: a short or foreign packet must be skipped, not trusted.

   Try it with `netlab sh h1 ./bin/minitrace 10.4.33.2`.
4. Make a hop go quiet and see how your program copes. This rule discards
   everything r2 itself originates towards h1's network, which includes its
   ICMP errors, while r2 keeps forwarding other nodes' packets:

   ```
   netlab sh r2 ip rule add pref 100 iif lo to 10.4.3.0/24 blackhole
   ```

   Run the trace again, then remove the rule with
   `netlab sh r2 ip rule del pref 100`. (`ip rule` is the subject of lab 5.3.)
5. Trace to `10.4.99.1`, a network no router here knows. Your program reports
   success after a single hop. What came back, from whom, and why does the
   program take it for the destination? Real `traceroute` prints `!N` next to
   such a hop: which two fields of the ICMP header would you look at to do the
   same?

Then run `netlab check`.

## Review questions

<details><summary>A trace shows hop 3 as `*` but hops 4 and 5 answer normally. Is hop 3 dropping your traffic?</summary>

No. Hops 4 and 5 could only answer if hop 3 forwarded the probes aimed at
them. Hop 3 is merely not sending time-exceeded messages back to you, because
it rate-limits them, filters them, or was configured not to generate them.
</details>

<details><summary>Why does classic traceroute use a different destination port for every probe?</summary>

The quoted UDP header in the ICMP error is the only link between an answer and
the probe that caused it. With a distinct destination port per probe, a late
answer to an earlier probe cannot be mistaken for the answer to the current
one, and the program can send several probes at once and sort the answers out
afterwards.
</details>

<details><summary>The destination host runs a firewall that silently drops UDP to closed ports. What does a UDP traceroute to it look like, and what would you try instead?</summary>

Every router on the way answers, then the trace prints stars until it reaches
its maximum TTL, because the final "port unreachable" never comes. Use a probe
the host will answer: ICMP echo (`traceroute -I`) if it answers ping, or a TCP
SYN to a port known to be open (`traceroute -T -p 443`).
</details>

<details><summary>A reply to your ping arrives with TTL 52. What can you say about the path?</summary>

If the sender started at 64, twelve routers lie on the path *from it to you*.
It says nothing certain about the forward path, which may differ, and the
initial value is a guess: 64, 128 and 255 are the common ones, and 52 is far
from the other two.
</details>

<details><summary>In a binary you find a loop that sets IP_TTL to 1, 2, 3... and after each sendto() calls recvmsg() with flag 0x2000. What is it, and why does it not need root?</summary>

`0x2000` is `MSG_ERRQUEUE`. The program is a traceroute that uses `IP_RECVERR`:
the kernel matches each ICMP error to the UDP socket whose packet caused it and
queues it there. No raw socket is involved, so no `CAP_NET_RAW` is needed.
</details>

## Going deeper

- RFC 792 (time exceeded), RFC 1812 section 4.3 (what routers must put in ICMP
  errors), RFC 1393 (an alternative traceroute that never caught on)
- `man 8 traceroute`, `man 8 tracepath`, `man 7 ip` (`IP_TTL`, `IP_RECVERR`)
- "Paris traceroute" (Augustin et al., 2006) on tracing through load balancers
- `net/ipv4/ip_forward.c`, `net/ipv4/icmp.c` (`icmp_socket_deliver`)
