# 14.1 DHCP: a client that obtains and applies a lease

## Why this matters

A machine that has no address has to ask for one, over IP, without
being able to send or receive ordinary IP packets. DHCP's answer is a
UDP exchange between 0.0.0.0 and 255.255.255.255, and making a socket
do that is the first thing every DHCP client has to solve. It is also
where small clients differ most from each other and where they go
wrong.

What comes back is trusted completely. Four messages give a host its
address, its default router and its DNS server, and the protocol has no
authentication at all: whoever answers first is believed. On an
unmanaged LAN that makes a DHCP server the cheapest way to get into the
path of every other host.

Every embedded device has one of these clients, often a small one
written for the product. It parses a list of type-length-value options
from a datagram that anyone on the link can send, usually as root,
usually before any firewall is up. In this lab you write that client
and its parser, with a server next to you that sends what a careful
parser must refuse.

## Concepts

**The message** is BOOTP's, a fixed 236-byte header from 1985, followed
by a four-byte magic cookie and options:

```
 op      1   1 BOOTREQUEST (from a client), 2 BOOTREPLY (from a server)
 htype   1   hardware type, 1 for Ethernet
 hlen    1   hardware address length, 6
 hops    1   0 from a client; each relay adds 1
 xid     4   transaction ID, chosen by the client, copied by the server
 secs    2
 flags   2   0x8000: "answer me by broadcast"
 ciaddr  4   the client's address, only if it already has and uses one
 yiaddr  4   "your address": what the server hands out
 siaddr  4   next server (for network boot)
 giaddr  4   relay agent's address, 0 if there was no relay
 chaddr 16   client hardware address, zero-padded
 sname  64   server name   \  used for network boot,
 file  128   boot file     /  otherwise zero
 cookie  4   63 82 53 63: DHCP options follow
```

The client sends from port 68 to port 67 and the server answers *to
port 68*, whatever port the request came from. A request is padded
with zeros to at least 300 bytes, BOOTP's minimum.

**Options** are type (1 byte), length (1 byte), value. Two have neither
length nor value: 0 is padding and 255 ends the list. They may come in
any order.

| Code | Name | Value |
|---|---|---|
| 53 | message type | 1 DISCOVER, 2 OFFER, 3 REQUEST, 4 DECLINE, 5 ACK, 6 NAK, 7 RELEASE |
| 50 | requested address | in a REQUEST: the address the client wants |
| 54 | server identifier | the server's address: which server is meant |
| 51 | lease time | seconds, 32 bits |
| 1 | subnet mask | |
| 3 | router | one or more addresses, 4 bytes each |
| 6 | DNS servers | one or more addresses |
| 15 | domain name | text, not zero-terminated |
| 55 | parameter request list | the option codes the client would like to get |

**The exchange.**

```
 client 0.0.0.0:68                                      servers :67
   | DISCOVER  to 255.255.255.255, xid X ------------------> |
   | <------- OFFER  xid X, yiaddr A, option 54 = server S   |   (each server that has an address to give)
   | REQUEST   to 255.255.255.255, xid X,                    |
   |           option 50 = A, option 54 = S ---------------> |
   | <------- ACK    xid X, yiaddr A, mask, router, lease    |   (from S only)
```

- The client does not have the address after the OFFER. It has it
  after the ACK. Until then `ciaddr` stays 0 and the address goes in
  option 50.
- The REQUEST is a broadcast although the client now knows the
  server's address. Every server that made an offer has reserved an
  address; the REQUEST names one server in option 54, and all the
  others see that they were not chosen and release theirs.
- A server that cannot grant the REQUEST answers NAK, and the client
  starts again with a DISCOVER.
- Later, at half the lease time, the client renews with a REQUEST sent
  by unicast to the server from its address, with that address in
  `ciaddr` and without options 50 and 54. It gives the address back
  with RELEASE, and refuses one that it finds in use with DECLINE.

**How a reply reaches a client that has no address.** A normal unicast
needs ARP, and the client cannot answer ARP for an address it does not
have yet. RFC 2131 gives the server two ways:

- If the client set the *broadcast flag*, the reply goes to
  255.255.255.255, in an Ethernet broadcast.
- Otherwise the server sends it to `yiaddr` in a frame addressed to
  `chaddr`, without ARP. That is a unicast to an IP address the
  receiver does not own. A client that reads from a raw socket can take
  it. An ordinary IP stack does not deliver it: the address is not
  local, so the packet is discarded before it gets near a socket.

A client that uses a UDP socket, like yours, therefore sets the flag.

**What ties a reply to a request.** Port 68 on a link receives every
broadcast reply: answers to other clients, answers to an attempt this
client gave up a second ago, and anything a third machine chooses to
send. A reply belongs to the exchange if `op` is 2, `xid` is the
client's, `chaddr` is the client's, the cookie is right, and the
options can be walked to their end. None of this is a secret from
someone on the link, who sees the DISCOVER and its xid. The checks sort
out accidents and stale answers, and the option walk keeps the parser
inside the datagram. They do not make an answer trustworthy.

**Relay agents.** A broadcast stops at a router, so a subnet without a
server needs a relay agent, usually the router. It receives the
client's broadcast, writes the address of the interface it arrived on
into `giaddr`, increments `hops`, and sends the message by unicast to a
server it was configured with. The server chooses the pool by `giaddr`
(that is the only way it can know which subnet the client is on) and
replies to `giaddr`, port 67. The relay passes the reply to the client
in the same way a server on the link would. The client cannot tell.

**Rogue servers.** A second server on the link answers every DISCOVER
too. A client takes the first usable OFFER, so the faster server wins,
and it then decides the client's router and DNS server. The defence is
not in DHCP. Managed switches have *DHCP snooping*: BOOTREPLY messages
are forwarded only when they arrive on a port marked as trusted.

## In the kernel and in C

- **The socket.** `socket(AF_INET, SOCK_DGRAM, 0)`, then, before
  `bind()` to 0.0.0.0 port 68:
  - `SO_BINDTODEVICE` with the interface name. In a namespace whose
    only interface has no address there are no routes, and `sendto()`
    to 255.255.255.255 fails with `ENETUNREACH`. Tied to a device
    (`sk->sk_bound_dev_if`), the route lookup has an output interface
    and succeeds; the source address is 0.0.0.0 because the device has
    none to offer. On input the UDP socket lookup compares the device
    a datagram arrived on with the socket's, so replies on other
    interfaces do not reach it.
  - `SO_BROADCAST`. Without it the same `sendto()` fails with `EACCES`:
    a destination that resolves to a broadcast route needs the socket's
    consent.
  - `SO_REUSEADDR`, so that two clients, one per interface, can both
    bind port 68.

  Port 68 is below 1024 and the ioctls below change the interface, so
  the client needs `CAP_NET_BIND_SERVICE` and `CAP_NET_ADMIN`: it runs
  as root.
- **Receiving.** The limited broadcast 255.255.255.255 is accepted by
  `ip_route_input_slow()` before any table is consulted, which is why
  an interface without an address receives it. A unicast to `yiaddr`
  fails the route lookup instead; with forwarding off the packet ends
  in `ip_error()`, which counts it as `IpInAddrErrors` and frees it.
  Step 6 of the lab shows exactly that.
- **Why larger clients use a packet socket.** ISC `dhclient` and
  busybox `udhcpc` send and receive the first exchange on an
  `AF_PACKET` socket with a BPF filter for UDP port 68, and build the
  IP and UDP headers themselves, checksums included (labs 1.2, 6.1).
  That works identically on every kernel, and it can take the unicast
  reply described above. `udhcpc` switches to an ordinary UDP socket
  once it has an address and only needs to renew.
- **The xid** is compared, never interpreted, so no byte order
  conversion is needed. Take it from `getrandom()` and choose a new one
  for every attempt: an answer to the attempt you abandoned must not
  match the one in progress.
- **Walking options.** Three ways to leave the buffer, each needing
  its own test: the code byte at the end of the datagram, the length
  byte beyond it, and a length that points past it. A fourth mistake
  is trusting the length for a fixed-size copy: an option 1 with
  length 2 is malformed and must not be copied as four bytes. `recv()`
  returns one datagram per call and its length; bytes of the buffer
  beyond that are left over from the previous datagram.
- **Applying the lease** with the ioctls of `ifconfig` and `route`, on
  any `AF_INET` socket:
  - `SIOCSIFADDR` (0x8916) with a `struct ifreq`: the name in
    `ifr_name`, a `struct sockaddr_in` in `ifr_addr`. The kernel gives
    the new address the netmask of its historical class, /8 for
    10.x.x.x, and adds the connected route for that prefix.
  - `SIOCSIFNETMASK` (0x891c) corrects the mask. The broadcast address
    and the connected route follow.
  - `SIOCADDRT` (0x890b) with a `struct rtentry` (`<net/route.h>`):
    `rt_dst` and `rt_genmask` 0.0.0.0, `rt_gateway` the router,
    `rt_flags` `RTF_UP | RTF_GATEWAY`, `rt_dev` the interface name. The
    gateway has to be reachable through a connected route at that
    moment, so the order matters.

  The same result through rtnetlink is one `RTM_NEWADDR` with the
  prefix length in it and one `RTM_NEWROUTE` (lab 5.5); that is what
  `ip` and the larger clients do. The ioctls are what busybox and a
  great deal of firmware use.
- **In a disassembler** a DHCP client shows: `setsockopt(fd, 1, 25,
  ...)` with an interface name (`SO_BINDTODEVICE`) and `setsockopt(fd,
  1, 6, ...)` (`SO_BROADCAST`); `bind()` and `sendto()` with the ports
  as the byte pairs `00 44` and `00 43`; the cookie, either as the
  bytes `63 82 53 63` or, compared as a 32-bit load on a little-endian
  machine, as the immediate 0x63538263; the ioctl numbers above and
  0x8927 (`SIOCGIFHWADDR`, to learn the MAC address); and a loop that
  loads a byte, compares it with 0xff and 0, loads the next byte and
  adds it plus two to an index. The comparison of that index with the
  received length, or its absence, is what to look at. The `switch` on
  the option code under it shows which options the client acts on, and
  the copies in its cases show whether lengths were checked.

## Lab

```
  h1    (no address) --+                           +-- h2 (no address)
  dhcp  10.14.1.2    --+-- sw1 --- gw --- sw2 -----+-- pc (no address)
  rogue 10.14.1.x    --+   eth0 .1.1   .2.1 eth1
```

`dhcp` serves both subnets. `gw` is a relay agent for sw2, where there
is no server. `pc` asks for a lease, releases it and asks again every
six seconds, so there is always an exchange to watch. `rogue` is a
second DHCP server that nobody set up on purpose.

Your program is `minidhcp IFACE`: it obtains a lease, prints it, and
configures the interface. The skeleton has `main()`, the structures,
`wait_reply()` and the helpers; you write five functions. The comments
above each say exactly what the check expects.

1. **Watch an exchange before you write one.** On gw, capture pc's:

   ```
   netlab sh gw tcpdump -leni eth1 -vv port 67 or port 68
   ```

   Four messages. Note the IP source and destination and the Ethernet
   destination of each. Then capture on `eth0` instead and look at the
   same exchange on its way to the server: source address and port,
   destination, `hops`, `giaddr`. `tcpdump -vv` decodes the header
   fields and the options; add `-X` and find `giaddr` at offset 24 of
   the BOOTP message yourself.
2. **`open_socket()` and `build_message()`.** Run `./bin/minidhcp
   eth0` in h1 with a capture on h1's eth0. Try it once with only
   `bind()`, and once more with `SO_BINDTODEVICE` added, printing
   `errno` where `send_message()` fails, and compare with the list
   above. When the DISCOVER leaves, compare it with pc's, field by
   field.
3. **`parse_reply()` and `acquire()`.** Two OFFERs come back. From
   which addresses, how far apart, and what does each say the router
   is? Which one does your client take, and which message tells the
   other server that it lost?
4. **`apply_lease()`.** `ip addr show eth0` and `ip route` in h1. Then
   leave out the `SIOCSIFNETMASK` call once, run it again after `ip
   addr flush dev eth0`, and look at both again. Why does the default
   route still get added in that state, and what would be wrong with
   the host?
5. **The rogue.** For a moment, make `acquire()` skip any OFFER whose
   server identifier is 10.14.1.2, so that the other server's is the
   first one it accepts. Look at `ip route` in h1, ping 10.14.2.1, and
   capture on rogue's eth0. Where do h1's packets go now? Undo it.
6. **The broadcast flag.** `ip addr flush dev eth0` in h1, start a
   capture on eth0, and run the lab's own client without the flag:

   ```
   netlab sh h1 nstat -az 'Ip*'
   netlab sh h1 python3 lib/netlab/dhcpd.py client eth0 --no-broadcast
   netlab sh h1 nstat -az 'Ip*'
   ```

   The OFFER is in the capture, to which destination address and which
   MAC? The client reports no lease. Which counter moved? (`-a` prints
   absolute values. Without it nstat prints the change since its last
   run, from a history file that all namespaces share.) On dhcp, `ip
   neigh` has an entry for the offered address that no ARP exchange
   produced: the server wrote it with `SIOCSARP` before it sent.
7. **Through the relay.** Run minidhcp in h2 and capture on both of
   gw's interfaces. Which address is the lease from, and how did the
   server know?
8. **A server that misbehaves.** The server reads its configuration
   again whenever the file changes. Put some of `"wrong-xid"`,
   `"wrong-mac"`, `"wrong-op"`, `"bad-cookie"`, `"truncated"`,
   `"late-offer"`, `"nak-once"` and `"silent"` into the `faults` list
   in `/run/netlab/dhcp-dhcpd.json` and run your client against each.
   The bogus replies arrive before the real OFFER and offer different
   addresses, so a client that accepts one ends up with the wrong
   lease. `lib/netlab/dhcpd.py` documents them.

Then run `netlab check`.

## Review questions

<details><summary>Why is the REQUEST sent to 255.255.255.255 when the client already knows the server's address?</summary>

For the servers it did not choose. Each OFFER reserves an address in
that server's pool. The REQUEST carries the chosen server's address in
option 54, and because it is a broadcast every server on the link
reads it: the chosen one answers with an ACK, the others see another
server's identifier and release what they had reserved. A unicast
REQUEST would leave their addresses reserved until a timer ran out.
There is a second reason: the client still has no address, so it could
not send a normal unicast anyway.
</details>

<details><summary>A client without the broadcast flag gets no lease, although a capture on its interface shows the OFFER arriving. Where is the OFFER lost?</summary>

In the client's IP layer. The server sent it to `yiaddr`, in a frame
addressed to the client's MAC address, so the interface accepts the
frame. The IP destination is an address the host does not have. The
route lookup for an incoming packet finds no local address and no
route; a host that does not forward discards it and counts it under
`IpInAddrErrors`. It never reaches the UDP layer, so the socket's
options make no difference. Either the client asks for a broadcast, or
it reads frames below the IP layer.
</details>

<details><summary>Your client reads an option code at the last byte of a datagram. What must the parser do, and what does one that does not check do?</summary>

Reject the message: unless the code is 255 or 0, a length byte must
follow and there is none. A parser that does not check reads the length
from the byte after the datagram, which is whatever an earlier, longer
datagram left in the buffer, and then reads that many bytes of "value"
from further on. With a 1500-byte buffer on the stack this stays inside
the buffer and yields stale data as option values: an address, a
router, a lease time taken from a previous message. With a buffer sized
to the datagram it reads beyond it. The sender chooses the length byte
in the other case, a length that points past the end, and with it how
far the parser reads.
</details>

<details><summary>What can the rogue server do to a client that accepts its offer, and why does the client's validation not help?</summary>

It chooses the client's router and DNS server, so it can route all of
the client's off-link traffic through itself and answer every name
lookup as it likes; with a short lease it keeps control at each
renewal. Everything `parse_reply()` checks is true of the rogue's
OFFER: it is a correct reply to this client's DISCOVER. DHCP has no way
of telling an authorised server from any other machine on the link.
What limits a rogue is that it must answer first, and what stops it is
a switch that drops BOOTREPLY messages from ports where no server
should be.
</details>

<details><summary>The server is on 10.14.1.0/24 and receives a DISCOVER from 10.14.2.1, port 67. How does it decide which address to offer, and where does it send the OFFER?</summary>

By `giaddr`. A relay agent put the address of its interface on the
client's subnet there, so the server looks for a pool that contains
10.14.2.1 and offers an address from it. The IP source address of the
packet would be a worse guide: it is whatever address the relay sent
from. The OFFER goes by unicast to `giaddr`, port 67, not to the
client, which has no address and is not on the server's link. The
relay recognises its own address in `giaddr` and delivers the message
on that interface, by broadcast or to `yiaddr` according to the flag.
</details>

<details><summary>Why a new transaction ID for every attempt, and not one for the lifetime of the program?</summary>

Because answers can be late. If the first DISCOVER timed out and the
second reused its xid, an OFFER for the first could arrive after the
second REQUEST had been sent and be read as part of the current
exchange. With a fresh xid, everything that belongs to an abandoned
attempt fails the xid comparison. The lab's server sends an extra
OFFER between your REQUEST and its ACK for a related reason: matching
the xid is necessary, and the client must still look at the message
type to know which reply it is waiting for.
</details>

## Going deeper

- RFC 2131: section 3.1 for the exchange, 4.1 for how replies are
  addressed, 4.4 for the client's state machine, including renewal
  (T1) and rebinding (T2). RFC 2132 lists the options. RFC 1542 has
  the relay agent's rules
- `man 7 socket` (`SO_BINDTODEVICE`, `SO_BROADCAST`), `man 7
  netdevice` (the `SIOCSIF*` ioctls and `struct ifreq`), `man 7 ip`
- `net/ipv4/devinet.c`: `devinet_ioctl()`, where `SIOCSIFADDR` picks
  the class mask with `inet_abc_len()`; `net/ipv4/fib_frontend.c`:
  `ip_rt_ioctl()`, which turns a `struct rtentry` into the same request
  that rtnetlink makes
- busybox `networking/udhcp/dhcpc.c` and `packet.c`: a complete client
  in a few files, with the raw-socket and kernel-socket modes side by
  side. Its option parser is worth reading with this lab's faults in
  mind
- `dnsmasq`'s `src/dhcp.c` for the server side of "send to yiaddr
  without ARP", and option 82 (relay agent information, RFC 3046),
  which relays add and switches with DHCP snooping check
- DHCPv6 (RFC 8415) is a different protocol: link-local source
  addresses, multicast to ff02::1:2, ports 546 and 547, and no BOOTP
  header
