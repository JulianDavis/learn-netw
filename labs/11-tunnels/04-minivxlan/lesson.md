# 11.4 Writing a VXLAN endpoint

## Why this matters

Lab 11.3 configured VXLAN. This lab implements it: a program that is
one end of a VXLAN tunnel, talking to the kernel's implementation at
the other end. There is no better way to be sure what the eight bytes
mean than to have a real VTEP reject your packets until they are right.

The shape of the program matters more than the protocol. A file
descriptor that yields frames on one side, a datagram socket on the
other, a loop that moves data between them and a header in between:
that is every user-space tunnel. OpenVPN, tinc, the user-space
WireGuard implementations, the data path of a software switch and the
toy VPN of lab 12.2 are all this program with more in the middle. When
you take apart a vendor's "secure tunnel" daemon, this skeleton is what
you look for first, and what remains after you have found it is the
interesting part.

The second half of the lab is about what such a program must refuse. A
tunnel endpoint is a door into a LAN that is open to anyone who can
send it a datagram.

## Concepts

**The two sides.**

```
   kernel on a                      minivxlan                    network
 +-------------+  read()   +----------------------+  sendto()
 |    tap0     | --------> | prepend 8-byte header | ---------> b:4789
 | 10.11.40.1  | <-------- | check and strip it    | <--------- from b
 +-------------+  write()  +----------------------+  recvfrom()
```

- The TAP device (lab 10.2) gives the program each Ethernet frame the
  kernel transmits on tap0, one frame per `read()`, and receives each
  frame the program `write()`s.
- The UDP socket is bound to port 4789. One `sendto()` is one datagram
  is one frame; one `recvfrom()` returns exactly one datagram. UDP
  keeps message boundaries, so no framing is needed: the length of the
  inner frame is the length of the datagram minus eight.

**Waiting on two descriptors.** The program cannot block in `read()`
on one side while a datagram waits on the other. `poll()` (or `select`,
or `epoll`) sleeps until either is readable and says which. This is
the event loop of every proxy and tunnel; a variant with two threads,
one per direction, is equally common and equally valid.

**Encapsulation** is eight bytes: 0x08, three zero bytes, the VNI in
three bytes, a zero byte. The reserved bits are sent as zero, and that
is not a formality here: the Linux VTEP at the other end drops a packet
that has bits set it does not know.

**Decapsulation is validation.** A datagram that arrives on port 4789
can come from anyone and contain anything. Before its payload is
written to the TAP device, which puts it on the LAN as a received
frame, the program checks:

1. *Length.* At least a VXLAN header and an Ethernet header. Datagrams
   of 0, 1 or 8 bytes exist; a parser that reads byte 4 of a one-byte
   datagram reads whatever was in the buffer before.
2. *The I flag.* Without it the VNI field is not valid.
3. *The VNI.* Frames of another segment do not belong on this one.
   That is the whole isolation VXLAN offers.
4. *The source address.* The kernel's vxlan device accepts frames from
   any VTEP, since it cannot know them all in advance. A point-to-point
   endpoint knows its one peer and should accept from nobody else.

None of this is cryptographic. The source address of a UDP datagram is
whatever the sender wrote into it; on a network that lets hosts spoof
(lab 5.4 is about the filter that stops it), the fourth check keeps out
only the honest. But the checks are the difference between "anyone on
the internet can put frames on my LAN" and "someone who can spoof my
peer's address on the path to me can".

**What the kernel's VTEP does that this one does not.**

- *Source port per flow.* The program's socket is bound to one port,
  so every packet it sends has source port 4789 and all its traffic
  hashes onto one underlay path. The kernel's device varies the source
  port by inner flow. The receiving side does not care either way: the
  source port carries no meaning in VXLAN, and requiring a particular
  one would break interoperability.
- *A forwarding table.* One peer, no learning, no flooding.
- *Speed.* Each frame costs two system calls and two copies between
  kernel and user space, and the kernel's segmentation and checksum
  offloads are lost at the TAP boundary.

**MTU.** tap0 is created with an MTU of 1500, so a full-size inner
packet becomes a 1550-byte outer one. A UDP socket's datagrams may be
fragmented by the sending host when they exceed the route's MTU, so
this "works", in two fragments per packet. The honest setting is an
MTU of 1450 on tap0.

## In the kernel and in C

- The TAP side is lab 10.2: `open("/dev/net/tun")`,
  `ioctl(TUNSETIFF)` with `IFF_TAP | IFF_NO_PI`. `tap_open()` is given.
- The socket: `socket(AF_INET, SOCK_DGRAM, 0)`, then `bind()` to a
  `struct sockaddr_in` with the local address and `htons(4789)`. Bound
  to a specific address, the socket receives only datagrams sent to
  that address. `sendto()` names the destination per call; `recvfrom()`
  fills in the sender's address and port.
- `recvfrom()` returns one datagram per call. If the buffer is smaller
  than the datagram, the rest is discarded and the call still succeeds
  (the `MSG_TRUNC` flag in `recvmsg()`'s `msg_flags` reports it), so
  the buffer must hold the largest datagram that can arrive. A return
  value of 0 is a valid, empty datagram, not end of file.
- `poll()`:

  ```c
  struct pollfd fds[2] = { { .fd = tap, .events = POLLIN }, { .fd = sock, .events = POLLIN } };
  poll(fds, 2, -1);               /* then test fds[i].revents & POLLIN */
  ```

  `POLLERR`, `POLLHUP` and `POLLNVAL` in `revents` are reported even if
  not asked for. A loop that ignores them spins at 100 % CPU when a
  descriptor fails.
- The UDP checksum of the outer datagram is computed by the kernel.
  For IPv4 it is optional in UDP (a zero field means "none"), and
  tunnel implementations often leave it out, because the inner packets
  carry their own checksums.
- Fragmentation is governed per socket by `IP_MTU_DISCOVER`
  (`setsockopt(fd, IPPROTO_IP, ...)`): with the default
  `IP_PMTUDISC_WANT` the kernel sets DF on datagrams that fit the path
  MTU and fragments those that do not; `IP_PMTUDISC_DO` always sets DF
  and makes `sendto()` fail with `EMSGSIZE` instead.
- An unconnected UDP socket is not told about ICMP errors that its
  datagrams cause, unless it sets `IP_RECVERR` and reads the error
  queue. If the peer is down, `sendto()` keeps succeeding. A
  `connect()`ed UDP socket gets `ECONNREFUSED` from a later call
  instead.
- On b, the kernel's receive path is `vxlan_rcv()` of lab 11.3. It
  finds the device by VNI and does not look at the source port.
- In a disassembler this program is: the `/dev/net/tun` string and
  ioctl 0x400454ca; `socket(2, 2, 0)`; a `bind()` whose `sockaddr_in`
  holds the port as bytes 12 B5; `poll()` with a count of 2; and, at
  the parse site, a comparison of the first received byte against 8
  and three byte loads at offsets 4 to 6 combined with shifts by 16 and
  8. The checks that are *missing* at that site are the finding.
- Faster user-space data paths batch (`recvmmsg()`/`sendmmsg()`,
  `io_uring`), bypass the socket layer (`AF_XDP`, DPDK), or use
  `IFF_VNET_HDR` on the TAP device to keep offloads.

## Lab

```
  a 192.0.2.1 --+
  b 192.0.2.2 --+-- sw1        b has vx0: VNI and addresses in `netlab status`,
  x 192.0.2.9 --+              remote 192.0.2.1, 10.11.40.2/24
```

b runs the kernel's VXLAN device. a gets the other end from your
program, `minivxlan IFNAME VNI LOCAL REMOTE`, started as `netlab
status` shows, after which you give tap0 the address 10.11.40.1/24 and
bring it up. x is a third machine on the underlay that has no business
in the tunnel.

1. Read the skeleton. Build it (`make`) and run it: it exits with an
   error until the TODOs are done.
2. **Implement `udp_open()`**. Check with `ss -uln` on a that the
   socket exists while the program runs (make `run()` sleep for a
   moment if you need to).
3. **Implement `encap()` and the TAP-to-socket half of `run()`.** Start
   the program, configure tap0, ping 10.11.40.2 from a and capture on
   a's eth0 (`tcpdump -lni eth0 -xx udp port 4789`). Compare your
   header, byte for byte, with what you decoded in lab 11.3. On b,
   watch `ip -s link show vx0` and `tcpdump -lni vx0`: do your frames
   arrive on vx0, and does b answer?
4. **Implement `decap()` and the other half of `run()`.** Ping in both
   directions.
5. Set one reserved bit on purpose (`out[3] = 1`) and ping again. What
   does b do with your packets? Put it back.
6. Compare the UDP source ports in a capture: of your packets, and of
   b's, for a ping and for a couple of UDP probes
   (`python3 lib/netlab/probe.py udp 10.11.40.1 9 x` from b). Does b
   insist on a source port? Do you?
7. Be the attacker. From x, send a datagram with a valid header for
   your VNI and a broadcast frame behind it, and watch tap0 on a
   (`tcpdump -leni tap0`):

   ```
   netlab sh x python3 -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); \
     s.sendto(bytes.fromhex('08000000' + 'VVVVVV' + '00' + 'ff'*6 + '02aa00000009' + '0806' + '00'*28), ('192.0.2.1', 4789))"
   ```

   with VVVVVV replaced by your VNI as six hex digits. It must not
   appear on tap0. Then send the same from b, where it is legitimate,
   and with a wrong VNI, and without the I flag.
8. Send datagrams of 0, 1 and 8 bytes. Your program must neither crash
   nor forward anything, and must keep working afterwards.
9. With tap0 at its default MTU, `ping -s 1472 10.11.40.2` from a and
   capture on eth0. How large would the outer packet be, and what
   leaves instead? Set tap0's MTU to the value that makes it fit.

Then run `netlab check`. It starts your program itself and configures
tap0.

## Review questions

<details><summary>b sends an ARP reply for 10.11.40.2. To which MAC address is the inner frame addressed, and why does a's kernel accept it?</summary>

To tap0's MAC address. The ARP request was generated by a's kernel,
which was speaking on tap0 itself (tap0 has the IP address), so the
request's source MAC was the interface's own. The reply comes back
through the tunnel, your program writes it to the descriptor, and the
kernel receives it on tap0 with a destination that matches the
interface's address. This is the opposite situation to lab 10.2, where
the host lived in the program and the interface's own MAC played no
part.
</details>

<details><summary>Without the source address check, what can x do, and what does it need to know?</summary>

Put any Ethernet frame on the overlay LAN as seen by a: forged ARP
replies that redirect a's traffic, packets to services on a that listen
only on the overlay address, frames with any source MAC. x needs a's
underlay address, the port (well known) and the VNI (24 bits, sent in
the clear in every packet, so one sniffed packet or a few million
guesses). With the check, x must also forge the peer's source address,
which works only where the network between x and a does not filter
spoofed sources. Neither is authentication.
</details>

<details><summary>Why does this tunnel use UDP and not TCP, apart from "VXLAN says so"?</summary>

UDP preserves message boundaries, so one datagram is one frame and no
length prefix or resynchronisation is needed. More important: the
tunnel should be as unreliable as a wire. Inner TCP connections do
their own retransmission and congestion control. Carried over an outer
TCP connection, a lost outer segment stalls *every* inner flow until it
is retransmitted (head-of-line blocking), and inner and outer
retransmission timers fight each other, which makes throughput
collapse under loss. Tunnels over TCP exist for getting through
firewalls, and they pay for it.
</details>

<details><summary>Your packets all have source port 4789; the kernel's vary. Who notices?</summary>

Not the receiver. Equal-cost multipath routers in the underlay, link
aggregation groups (lab 10.4) and multi-queue NICs notice: they hash
the outer five-tuple to choose a path or a queue, and a constant
five-tuple puts all traffic of this tunnel on one path and one CPU.
To imitate the kernel, the program would send from several sockets, or
from a raw socket, choosing the port from a hash of the inner
addresses and ports.
</details>

<details><summary>A reviewer says "the length check is redundant, `recvfrom()` cannot return less than a header". Is that right?</summary>

No. `recvfrom()` returns whatever the datagram's payload length is,
including zero. The bytes of the receive buffer beyond that length are
left over from the previous datagram, which may well have been a valid
one. Without the length check, a one-byte datagram is parsed with the
previous packet's VNI and flags, and "forwarded" with a length
computed from one minus eight. Bugs of exactly this kind are what one
looks for in a tunnel daemon.
</details>

## Going deeper

- RFC 7348, sections 4 and 5: the forwarding rules and the header
- `man 2 poll`, `man 7 udp`, `man 7 ip` (`IP_MTU_DISCOVER`,
  `IP_RECVERR`), `man 2 recvmmsg`
- `drivers/net/vxlan/vxlan_core.c`: `vxlan_rcv()` for the checks the
  kernel makes, `vxlan_build_skb()` for what it sends
- Open vSwitch's `lib/netdev-native-tnl.c`: a production user-space
  VXLAN, GRE and Geneve data path
- Lab 12.2, which puts authenticated encryption into the same loop
