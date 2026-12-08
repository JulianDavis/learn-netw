# 6.1 UDP by hand

## Why this matters

IP delivers packets to a machine. Programs need them delivered to a
*program*, and that step is all UDP adds: two port numbers, a length and a
checksum, eight bytes in total. DNS, DHCP, NTP, SNMP, syslog, VoIP, most
games, every discovery protocol in module 7 and QUIC (so most of the web)
ride on it. On small devices it is often the only transport, because it
needs no state and almost no code.

It is also the transport that trusts the most. There is no handshake, so
nothing proves that a datagram's source address belongs to its sender. In
this lab you build datagrams byte by byte, including the IP header, and
send one with someone else's address on it. Reflection attacks, forged DNS
answers and half of all firmware discovery bugs come down to that one
property.

## Concepts

**The header.** Four 16-bit fields, big-endian, followed by the data:

```
 0               16              31
+---------------+---------------+
|  source port  |   dest port   |
+---------------+---------------+
|    length     |   checksum    |
+---------------+---------------+
|            data ...           |
```

*Length* counts the header and the data, so its minimum is 8. The IP
header's total length already says how big the packet is; the two must
agree, and a parser that believes one while copying by the other has a bug
of the classic kind.

**Ports.** A port is a 16-bit number that names a socket on a host. A
server binds a known one (53 for DNS, 67 for DHCP, 123 for NTP). A client
normally lets the kernel choose an *ephemeral* port from
`net.ipv4.ip_local_port_range` (32768 to 60999 on Linux) at its first
send. The reply goes to that port, so the pair (address, port) on each side
is what ties a question to its answer. Nothing else does.

**What UDP does not do.** No connection, no acknowledgement, no
retransmission, no ordering, no flow control. One `sendto()` is one
datagram; one `recvfrom()` returns one datagram, whole, or (if the buffer
is too small) its beginning with the rest thrown away. Datagrams can be
lost, duplicated or reordered and the application is not told. Anything
that needs more builds it itself, which is what TCP (the rest of this
module), QUIC and every request/retry loop in a firmware image are.

**The checksum** is the same 16-bit one's-complement sum as in the IP and
ICMP headers (lab 4.2), computed over three things laid end to end:

```
pseudo-header:  source address (4)  destination address (4)
                zero (1)  protocol = 17 (1)  UDP length (2)
UDP header      with the checksum field set to 0
data            padded with one zero byte if its length is odd
```

The pseudo-header is never transmitted. It is there so that a datagram
delivered to the wrong address, or handed to the wrong protocol, fails the
check, since IP's own checksum covers only the IP header. This is also why
anything that rewrites addresses (NAT, module 8) must fix the UDP checksum
as well.

Two special values. A transmitted checksum of **0 means "none"**: the
sender did not compute one, and an IPv4 receiver accepts the datagram
unchecked. So if the sum happens to come out as 0, the sender transmits
0xFFFF instead, which is the same number in one's-complement arithmetic.
Over IPv6 the checksum is mandatory.

**No listener.** When a datagram arrives for a port no socket is bound to,
the host answers with an ICMP *destination unreachable, port unreachable*
(type 3, code 3), quoting the IP header and first bytes of the offending
datagram. The sender's kernel matches the quote to a socket; a `connect()`ed
UDP socket then gets `ECONNREFUSED` on a later call. This is the only way
UDP ever reports that nobody is there, and it is rate-limited
(`net.ipv4.icmp_ratelimit`, one per second per destination by default), so
silence proves nothing.

**The source address is a claim.** A datagram is complete in one packet,
and the receiver acts on it at once. If the source address is forged, the
answer goes to the forged address. Send a small question whose answer is
large to a thousand servers, with the victim's address as source, and the
victim receives a thousand large answers: a reflection (amplification)
attack. What stops forged sources is not UDP but filtering at the network
edge (reverse-path filtering, lab 5.4; BCP 38), and protocols that make
the client prove it can receive at its claimed address before they do
anything expensive.

**Offloading.** On a real NIC, and on veth, the kernel usually leaves the
UDP checksum of packets it builds itself to the device (lab 1.3). A capture
taken on the sending host then shows `bad udp cksum`, which is harmless.
Packets you build on a raw socket go out exactly as you wrote them.

## In the kernel and in C

- `struct udphdr` (`<netinet/udp.h>`, Linux field names): `source`, `dest`,
  `len`, `check`, all `__be16`. The BSD names `uh_sport`, `uh_dport`,
  `uh_ulen`, `uh_sum` are the same four fields.
- A raw socket for protocol 17, `socket(AF_INET, SOCK_RAW, IPPROTO_UDP)`,
  needs `CAP_NET_RAW`. With `IP_HDRINCL` (level `IPPROTO_IP`, value 3) what
  you pass to `sendto()` starts with the IP header. `raw(7)` lists what the
  kernel still touches: the IP checksum and total length are always filled
  in, the ID and the source address only if you left them 0. It does not
  look inside the payload, so the UDP checksum is yours. The destination
  for routing comes from the `sockaddr_in` given to `sendto()`; its port
  field is ignored.
- Sending goes through `raw_sendmsg()` and `raw_send_hdrinc()`
  (`net/ipv4/raw.c`): a route lookup for the destination, then the buffer is
  handed to the IP output path as it is. Nothing compares your source
  address with the addresses of the host.
- Receiving: every arriving packet whose protocol number matches is cloned
  to each matching raw socket by `raw_local_deliver()` *in addition to*
  normal processing. Your raw UDP socket sees every UDP datagram the host
  receives, IP header first, and the kernel's own UDP code processes the
  same datagram independently. That has a visible consequence in this lab.
- The normal path is `udp_rcv()` → `__udp4_lib_rcv()` (`net/ipv4/udp.c`):
  validate the length and checksum, look up a socket by destination address
  and port (`__udp4_lib_lookup_skb()`), queue the datagram on it. A bad
  checksum counts `UdpInCsumErrors` and `UdpInErrors` and the datagram is
  dropped without any reply. No socket counts `UdpNoPorts` and calls
  `icmp_send(skb, ICMP_DEST_UNREACH, ICMP_PORT_UNREACH, 0)`.
- An ordinary UDP socket (`SOCK_DGRAM`) is sent through `udp_sendmsg()`.
  `SO_NO_CHECK` makes it send checksum 0.
- In a disassembler: `socket(2, 3, 17)` is a raw UDP socket, `socket(2, 2,
  0)` or `(2, 2, 17)` an ordinary one. `setsockopt(fd, 0, 3, ...)` is
  `IP_HDRINCL`. The checksum is a loop adding 16-bit words into a wider
  register, then `(sum & 0xffff) + (sum >> 16)` once or twice and a `not`.
  The pseudo-header shows up as the constant 17 (0x11, or 0x1100 after
  `htons`) added next to two 32-bit addresses and a length. A UDP parser
  worth auditing is one that reads `len` from the header and uses it
  without comparing it to the number of bytes received.

## Lab

```
 h1 .10 --+
          +-- sw1 -- .1 r1 .1 ---------- .2 srv
 h3 .30 --+
   10.6.1.0/24            10.6.10.0/24
```

srv echoes every UDP datagram sent to port 7 back to its source. Nothing
listens on srv's port 9. r1 forwards anything, whatever its source address.

1. Watch UDP from the receiving end. On srv run
   `tcpdump -lni eth0 -vv -X 'udp or icmp'`, and from bash on h1 send a
   datagram with `echo hello > /dev/udp/10.6.10.2/7`. In the hex dump find
   the four header fields. Which source port did h1's kernel choose? What
   is the length field, and why?
2. Send the same to port 9. What comes back, and what does it quote?
   `nstat -az UdpNoPorts` on srv counts these.
3. **Write `udpcraft`.** In `udpcraft.c` implement `udp_checksum()`,
   `build()` and `wait_reply()`. Build with `make` and run

   ```
   netlab sh h1 ./bin/udpcraft 10.6.1.10 40000 10.6.10.2 7 hello
   ```

   It must print `reply from 10.6.10.2:7: hello`. Try a message with an
   odd number of bytes: that is where checksum code usually breaks.
4. Keep tcpdump running on srv during step 3. After srv's echo, h1 sends
   something you did not write. What is it, and why does h1's kernel send
   it although your program received the reply? (What does the kernel's own
   UDP code know about port 40000?)
5. Break the checksum on purpose: add 1 to it before sending. tcpdump on
   srv says `bad udp cksum`, nothing comes back, and `nstat -az
   UdpInCsumErrors` on srv has moved. Now send checksum 0 instead: srv
   answers. Put the code back.
6. Send to port 9: your program must print
   `port unreachable from 10.6.10.2` and exit 1. Run it three times in
   quick succession. Why does it sometimes print `no reply`?
7. Lie about who you are. Run tcpdump on h3, then on h1:

   ```
   ./bin/udpcraft 10.6.1.30 40000 10.6.10.2 7 boo
   ```

   Where does srv's answer go? What does h3 do with it? What did your
   program see? Nothing on the path objected: think about which device
   could have, and with which setting from module 5.

Then run `netlab check`.

## Review questions

<details><summary>Why does the UDP checksum include addresses that are not in the UDP header?</summary>

To catch misdelivery. IP's checksum protects only the IP header, and only
hop by hop: routers recompute it. If a datagram reaches the wrong host, or
is handed to the wrong protocol, because of a corrupted or mistranslated
address, the UDP data itself is intact and a checksum over UDP alone would
pass. Including source, destination, protocol and length ties the payload
to the conversation it belongs to. The price is that anything rewriting
addresses must also rewrite the transport checksum.
</details>

<details><summary>Your program received srv's echo, yet h1 answered it with an ICMP port unreachable. Explain, and say how a real tool avoids this.</summary>

The raw socket gets a copy of every incoming UDP datagram; it does not
consume them. The kernel's UDP input runs as well, finds no socket bound to
port 40000, and reports that to the sender. Tools that build their own UDP
either bind an ordinary UDP socket to the source port (and never read from
it), so the kernel finds a socket, or drop the ICMP with a firewall rule.
The same effect returns in lab 6.3 with TCP, where the kernel's reply is a
RST.
</details>

<details><summary>A DNS server answers a 60-byte question with a 3000-byte answer. Why is that dangerous on UDP, and what do servers do about it?</summary>

An attacker sends the question with the victim's address as source. The
server cannot tell, and sends 50 times as much traffic to the victim as the
attacker spent. Defences: answer large responses with "truncated, retry
over TCP" (TCP's handshake proves the client receives at its address),
limit the response rate per client address, require a cookie the client
could only have learned from an earlier answer, and at the network level
drop packets whose source address cannot be reached through the interface
they arrived on.
</details>

<details><summary>A receiver sees a UDP datagram with checksum 0x0000 and another with 0xFFFF. What does each mean?</summary>

0x0000: the sender computed no checksum; over IPv4 the datagram is accepted
without verification (over IPv6 it is invalid). 0xFFFF: a real checksum
whose computed value was zero. One's-complement arithmetic has two
representations of zero, and the all-ones one is transmitted so that
all-zeroes can keep its special meaning.
</details>

<details><summary>You sent 20 datagrams to a closed port and got 3 ICMP errors. Is the host dropping your packets?</summary>

Not necessarily. Linux limits ICMP errors per destination
(`icmp_ratelimit`, 1000 ms) and globally (`icmp_msgs_per_sec`). The
datagrams arrived and were counted in `UdpNoPorts`; most of the errors were
simply not sent. This is why UDP port scanning is slow and unreliable: the
only evidence of a closed port is an optional, rate-limited message, and an
open port that does not answer your particular payload is just as silent.
</details>

## Going deeper

- RFC 768 (UDP, three pages), RFC 1071 (computing the Internet checksum),
  RFC 1122 section 4.1 (host requirements for UDP), RFC 8085 (guidelines for
  applications using UDP)
- `man 7 udp`, `man 7 raw`, `man 7 ip` (`IP_HDRINCL`, `IP_RECVERR`)
- `net/ipv4/udp.c` (`__udp4_lib_rcv`, `udp_sendmsg`), `net/ipv4/raw.c`
  (`raw_sendmsg`, `raw_send_hdrinc`, `raw_local_deliver`)
- BCP 38 (RFC 2827) on filtering forged source addresses
- `nstat -az 'Udp*'` for the full set of UDP counters
