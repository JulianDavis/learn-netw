# 4.2 ICMP and writing ping

## Why this matters

IP itself never reports anything: a router that cannot deliver a packet just
drops it. ICMP is the side channel that says why. "Network unreachable",
"fragmentation needed", "time exceeded" and "use that other router instead" are
all ICMP messages, and every diagnostic tool you will write in this module is a
program that provokes one and parses it. Writing `ping` yourself teaches the
three things all of them share: the Internet checksum, raw sockets, and
matching an answer to the packet that caused it. ICMP is also an attack
surface (redirects reroute traffic, errors can tear down connections), so it
pays to know exactly what a host will believe.

## Concepts

**ICMP rides inside IP**, protocol number 1. It has no ports. Every message
starts with the same 8 bytes, `struct icmphdr` (`<netinet/ip_icmp.h>`):

| Field | Bytes | |
|---|---|---|
| `type` | 1 | what kind of message |
| `code` | 1 | sub-type |
| `checksum` | 2 | over the whole ICMP message |
| rest of header | 4 | depends on the type |

The types you will meet constantly:

| Type | Code | Meaning | Rest of header |
|---|---|---|---|
| 8 | 0 | echo request | identifier (2), sequence (2) |
| 0 | 0 | echo reply | the same identifier and sequence |
| 3 | 0 | network unreachable: a router has no route | unused |
| 3 | 1 | host unreachable: the last router got no ARP answer | unused |
| 3 | 3 | port unreachable: the host has no listener on that UDP port | unused |
| 3 | 4 | fragmentation needed and DF set | next-hop MTU in the last 2 bytes |
| 3 | 13 | administratively prohibited (a filter) | unused |
| 5 | 1 | redirect for host | address of the better gateway |
| 11 | 0 | time exceeded: TTL reached zero in transit | unused |

**Echo.** A request carries an identifier, a sequence number and arbitrary
payload. The receiver copies all three into a reply and sends it back. The
identifier exists so that several programs pinging at once can tell their
replies apart; the sequence number tells one program's requests apart.

**Errors quote the packet that caused them.** After the 8-byte ICMP header an
error message carries the offending packet's IP header and at least the first
8 bytes of its payload (RFC 792). Those 8 bytes are no accident: they hold the
UDP or TCP port numbers, or the ICMP echo identifier and sequence, which is
exactly what the original sender needs to work out which of its sockets the
error is about. Linux quotes as much of the packet as fits in a 576-byte error
(RFC 1812).

A host never sends an ICMP error about another ICMP error, about a broadcast or
multicast packet, or about any fragment but the first. Otherwise errors could
multiply. Errors are also **rate-limited**: by default Linux sends a given
destination at most one per second, after an initial burst
(`net.ipv4.icmp_ratelimit` = 1000 ms; `icmp_ratemask` selects types 3, 4, 11
and 12). A missing error therefore proves nothing.

**The Internet checksum** (RFC 1071) is used by IP, ICMP, UDP and TCP:

1. Treat the data as a sequence of 16-bit words; pad an odd length with a zero
   byte.
2. Add them up in one's-complement arithmetic: add into a wider accumulator,
   then fold every carry out of bit 16 back into the low 16 bits.
3. Store the complement of the sum.

The checksum field itself counts as zero while computing. A receiver sums the
whole message including the stored checksum and must get `0xFFFF` (so the
complement is 0). The sum has a useful property: swapping the bytes of every
word swaps the bytes of the result. You can therefore add the words in
whatever order the CPU reads them and store the result without `htons()`. For
ICMP over IPv4 the checksum covers the ICMP header and payload only.

**Raw sockets.** `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)` needs
`CAP_NET_RAW`. With it:

- on **send** you supply everything after the IP header; the kernel writes the
  IP header and routes the packet. It does *not* compute the ICMP checksum.
- on **receive** you get the packet *with* its IP header, and you get a copy
  of **every** ICMP packet the host receives: other programs' echo replies,
  errors about other programs' packets, all of it. Filtering is your job.

Linux also has an unprivileged alternative, the "ping socket":
`socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`, allowed for groups listed in
`net.ipv4.ping_group_range` (the kernel default, `1 0`, allows nobody). The
kernel then owns the identifier, computes the checksum and delivers only that
socket's replies. Modern `ping` uses it when it can.

**Redirects.** If a router forwards a packet back out of the interface it
arrived on, to a next hop the sender could have reached directly, it forwards
the packet *and* sends the sender a redirect (type 5): "next time use that
gateway". A Linux host that accepts it stores a per-destination exception for
five minutes, visible as `<redirected>` in `ip route get`. An attacker on the
LAN can forge redirects to pull traffic through itself, so Linux accepts one
only if it comes from the gateway it is currently using for that destination, a
router ignores them altogether (turning on forwarding clears
`conf.all.accept_redirects`), and hardened hosts set `accept_redirects` to 0.

## In the kernel and in C

- `net/ipv4/icmp.c`: `icmp_rcv()` verifies the checksum and dispatches on type
  through the `icmp_pointers[]` table: `icmp_echo()` builds a reply with
  `icmp_reply()`, `icmp_unreach()` handles type 3 and passes the error to the
  transport protocol that owns the quoted packet, `icmp_redirect()` updates the
  route. Outgoing errors are built by `icmp_send()` (`__icmp_send()`), which is
  where the "never about an error or a non-first fragment" rules and the rate
  limit live.
- `net/ipv4/raw.c`: `raw_local_deliver()` hands a clone of each incoming
  packet to every raw socket bound to its protocol, before the protocol's own
  handler runs. `raw_sendmsg()` is the send side. Ping sockets are
  `net/ipv4/ping.c`.
- A raw socket can thin out what it receives with
  `setsockopt(fd, SOL_RAW, ICMP_FILTER, &struct icmp_filter)`, a 32-bit mask
  of types to drop.
- `net.ipv4.icmp_echo_ignore_all = 1` makes a host silent to ping. It still
  answers ARP (lab 3.2).
- In a disassembler: `socket(2, 3, 1)` is `AF_INET, SOCK_RAW, IPPROTO_ICMP`;
  `socket(2, 2, 1)` is the ping socket. The checksum is recognisable anywhere:
  a loop adding 16-bit loads into a 32-bit register, then `shr 16` / `and
  0xffff` / `add` (the fold, often twice), then `not`. A byte compare of the
  first payload byte against `8` or `0`, at an offset computed as
  `(buf[0] & 0xf) * 4`, is code stepping over an IP header to an ICMP type.

## Lab

```
                 sw1 (bridge)
        +-----------+-----------+
        |           |           |
       h1          r1          r2
   10.4.2.10    10.4.2.1    10.4.2.2          all /24
                    |           |
                   h2          h3
               10.4.20.2    10.4.21.2
```

h1's only route is a default through r1. r1 knows that h3's network is behind
r2.

1. Capture on h1 (`tcpdump -l -n -v -i eth0 icmp`) while you `ping -c 3
   10.4.20.2`. Find the identifier and sequence numbers, and note the TTL of
   the replies.
2. **Unreachable.** Ping `10.4.99.1` and `10.4.20.77` from h1. Two different
   errors come back from r1, one of them only after about three seconds.
   Explain the difference and the delay (what is r1 doing during those three
   seconds?).
3. **Redirect.** Ping h3 (`10.4.21.2`) with the capture running. Find the
   redirect, and look at the destination MAC of the echo requests before and
   after it. Then `ip route get 10.4.21.2` on h1.
4. **Write `miniping`.** `miniping.c` has the socket, argument parsing and
   timing in place. Implement the checksum, the request, and the receive loop,
   following the comments. The three output formats are fixed; `netlab check`
   compares them exactly.

   Build with `make` in the lab directory and try it:
   `netlab sh h1 ./bin/miniping 10.4.20.2`. While it runs, a `ping` in another
   shell on h1 is a good test that you only count your own replies.
5. Corrupt your checksum on purpose (add 1) and watch with tcpdump on h2: the
   request arrives, tcpdump flags it, and no reply is sent. Check
   `nstat -az IcmpInCsumErrors` on h2.

Then run `netlab check`.

## Review questions

<details><summary>Two copies of your miniping run at the same time against the same host. How does each avoid printing the other's replies?</summary>

Both raw sockets receive all the echo replies. Each process put its own
identifier (derived from its PID) in its requests, the host echoed it back, and
each process discards replies whose identifier is not its own. Without that
check both would count every reply.
</details>

<details><summary>Why must an ICMP error quote at least 8 bytes beyond the IP header?</summary>

The sender has to map the error to a socket. For UDP and TCP the first 8 bytes
hold both port numbers (and for TCP the sequence number); for ICMP echo they
hold the identifier and sequence. The quoted IP header gives the addresses and
protocol. Together that identifies the flow.
</details>

<details><summary>You ping a host and get no reply and no error. List three different things that would cause exactly that.</summary>

The host is ignoring echo requests (`icmp_echo_ignore_all`, or a firewall); a
router dropped the packet and its error was rate-limited or filtered on the way
back; the request arrived but the reply was lost because the far side has no
route back. Silence does not distinguish them. A capture at the far end does.
</details>

<details><summary>Why is accepting ICMP redirects a risk, and what limits it on Linux?</summary>

A redirect changes where a host sends packets for some destination, on the
word of an unauthenticated packet. Anyone on the same link who can forge the
gateway's source address can become the next hop for a victim's traffic. Linux
limits the damage by accepting redirects only from the gateway currently in
use for that destination, and not at all when the machine is a router. Turning
`accept_redirects` off removes the rest.
</details>

<details><summary>A stripped binary opens socket(2, 3, 1), calls setsockopt(fd, 255, 1, ...) and then loops on recvfrom. What is it doing?</summary>

Level 255 is `SOL_RAW` and option 1 is `ICMP_FILTER`: it is a raw ICMP socket
that asks the kernel to deliver only certain ICMP types. A program that only
listens like this is watching for ICMP: a ping-style tool waiting for replies,
or something using ICMP as a covert trigger.
</details>

## Going deeper

- RFC 792 (ICMP), RFC 1071 and RFC 1624 (the checksum and how to update it
  incrementally), RFC 1122 section 3.2.2 (what hosts must do with ICMP)
- `man 7 icmp`, `man 7 raw`, `man 7 ip`
- `net/ipv4/icmp.c`, `net/ipv4/raw.c`, `net/ipv4/ping.c`
- the iputils `ping` source, for everything a real implementation adds
