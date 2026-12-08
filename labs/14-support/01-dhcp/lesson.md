# 14.1 DHCP: a client that obtains and applies a lease

## Why this matters

A machine with no address cannot send an ordinary packet: the IP layer has
no source to put in the header, and the routing table is empty. Yet it has
to find a server, ask it for an address, and be answered — all before it
has one. DHCP is how almost every device on almost every network crosses
that gap, and the trick it uses (broadcast, at layer 2 and layer 3, from
0.0.0.0) is worth understanding in its own right.

For someone looking at a network, the DHCP exchange is also a confession.
In four short messages a client announces that it is new, and a server
hands out the address, the gateway, the DNS server, the domain name, and
often the boot file and the next-server for netbooting. A rogue server
that answers first can set all of those: point the gateway at itself, or
the DNS server, and it is in the middle of everything the client does. You
will write the client; a rogue server is on the lab LAN to show you why a
client must be careful which answer it believes.

## Concepts

### BOOTP, the frame DHCP rides in

DHCP is a set of options bolted onto an older protocol, BOOTP, and still
uses its 236-byte fixed header. The fields that matter:

```
 op      1   1 = request (client -> server), 2 = reply
 htype   1   1 = Ethernet
 hlen    1   6
 hops    1   0; a relay increments it
 xid     4   transaction ID: the client picks it, the server echoes it
 secs    2   seconds since the client began
 flags   2   top bit = BROADCAST; the rest reserved
 ciaddr  4   client IP, only once the client already has one (renewing)
 yiaddr  4   "your" IP: the address the server is giving out
 siaddr  4   next server (boot)
 giaddr  4   gateway: filled in by a relay agent, else 0
 chaddr 16   client hardware address, zero-padded
 sname  64   server host name (usually empty)
 file  128   boot file name (usually empty)
```

After that come the four magic bytes `63 82 53 63` — the number
`0x63825363`, which says "DHCP options follow" — and then the options.

### The options

Each option is a type byte, a length byte and that many bytes of value.
Two have no length: `0` (pad) and `255` (end). The ones this lab uses:

| Code | Name | Meaning |
|---|---|---|
| 1 | Subnet Mask | the mask for the address |
| 3 | Router | default gateway(s) |
| 6 | DNS | resolver(s) |
| 15 | Domain Name | the client's domain |
| 50 | Requested IP | "I want this one" (in a REQUEST) |
| 51 | Lease Time | seconds the address is the client's |
| 53 | Message Type | DISCOVER 1, OFFER 2, REQUEST 3, DECLINE 4, ACK 5, NAK 6, RELEASE 7 |
| 54 | Server Identifier | which server (its address) |
| 55 | Parameter List | which options the client wants back |
| 255 | End | no more options |

Option 53 is what makes a BOOTP message a particular kind of DHCP message.

### The four-message exchange

```
 client                                  server(s)
   |  DISCOVER  (broadcast)  ----------->  |   who will give me an address?
   |  <-----------  OFFER  (broadcast)     |   I offer you yiaddr
   |  REQUEST  (broadcast)   ----------->  |   I take the one from server 54
   |  <-----------  ACK    (broadcast)     |   it is yours for option 51 seconds
```

DISCOVER and REQUEST are broadcast even though the client has, by the
REQUEST, heard a specific offer. The REQUEST is broadcast on purpose: it
names the chosen server in option 54, so every *other* server that offered
hears the broadcast, sees it was not chosen, and puts its offer back. If
the client cannot use the address after all (another host answers an ARP
for it), it sends DECLINE; to give it up, RELEASE. If the server will not
honour a REQUEST (the address is gone, or the client moved to a new
subnet), it answers NAK, and the client starts over.

### Why broadcast, and the broadcast flag

The client has no address, so the server cannot send a normal unicast
reply: ARP for an address the client does not yet own would go unanswered.
Two ways around it. A server that can, writes the offered address into its
own ARP table and unicasts to it (this is what `dnsmasq` does with an
`SIOCSARP` ioctl). A client that cannot receive such a frame — because its
IP stack drops anything not addressed to one of its addresses, and it has
none — sets the **broadcast flag** in the BOOTP header, and the server
broadcasts the reply instead. A software client like yours, which has not
configured the interface yet, must set the flag. The lab shows what
happens when you do not: the OFFER is sent to an address the host does not
have, the kernel drops it, and `IpInAddrErrors` ticks up.

### Relays

A broadcast does not cross a router, so a subnet with no server of its own
needs a **relay agent** (often the router itself). It listens for the
client broadcasts, fills in `giaddr` with the address of the interface it
heard them on, and unicasts them to a configured server. The server reads
`giaddr` to know which subnet's pool to use, and sends the reply back to
the relay (to `giaddr`, UDP port 67), which broadcasts or unicasts it onto
the client's link. The client never knows a relay was involved.

## In the kernel and in C

The hard part is the socket, because it has to work before the interface
has an address. A plain UDP socket will not: `sendto()` to
255.255.255.255 fails with `EACCES` without `SO_BROADCAST`, and even with
it the kernel has no route for 255.255.255.255 and no source address to
choose. The fix is `SO_BINDTODEVICE`:

```c
int fd = socket(AF_INET, SOCK_DGRAM, 0);
setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5);
struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(68) };
bind(fd, (struct sockaddr *)&sa, sizeof(sa));   /* 0.0.0.0:68 */
```

Tied to a device, the socket sends out that interface regardless of the
routing table, and receives only frames that arrived on it. In the kernel
`SO_BINDTODEVICE` sets `sk->sk_bound_dev_if`, which `ip_route_output` and
the input path both consult. (A production client such as `dhclient` or
`systemd-networkd` goes lower still, using an `AF_PACKET` socket with a BPF
filter so it can both send and receive DHCP while the stack knows nothing
of the interface; `SO_BINDTODEVICE` on a UDP socket is enough for this
lab and for many embedded clients.)

Reading the answer, the one thing that ties a reply to your request is the
transaction ID. Port 68 receives every DHCP broadcast on the link —
answers to other clients, answers to attempts you have given up on, and
whatever a rogue server cares to send. A reply is yours only if `op` is 2,
the `xid` is the one you chose, the `chaddr` is your MAC, and the cookie is
`0x63825363`; and the options have to be walked without trusting their
lengths, because a malformed or truncated option must not read past the
end of the datagram. Your `parse_reply()` does exactly these checks.

Applying the lease is three ioctls on any `AF_INET` socket, the same ones
`ifconfig` and `route` use. `SIOCSIFADDR` with a `struct ifreq` sets the
address; note that the kernel then gives the interface the *classful* mask
(a `/8` for a 10.x address) until `SIOCSIFNETMASK` overrides it.
`SIOCADDRT` with a `struct rtentry` adds the default route through the
gateway. In a disassembler these calls look like any other `ioctl(2)`: the
request number in the second argument (`0x8916` is `SIOCSIFADDR`) is the
tell, and the third argument points at a `struct ifreq` or `struct
rtentry` whose first bytes are the interface name or a `sockaddr`.

## Lab

`netlab up 14.1`. Two LANs. On the first are `h1` (you, no address), the
real DHCP server, the gateway, and a second machine that also answers. On
the second are `h2` (no address) and `pc`, reached only through the
gateway, which relays DHCP for them.

Write `minidhcp.c`: five functions, each with a `TODO`. Build and run it on
`h1`:

```
netlab sh h1 ./labs/14-support/01-dhcp/bin/minidhcp eth0
```

It should print the lease and leave `eth0` configured with the address, the
mask and a default route. Watch the exchange from another shell:

```
netlab sh h1 tcpdump -i eth0 -en port 67 or port 68
```

You will see two servers answer your DISCOVER — the real one and the rogue.
Your client takes the first usable OFFER; the lab's rogue is slower, so the
real one wins, but notice that nothing stops you from taking the rogue's.
Then try the relay: run `minidhcp eth0` on `h2`, which has no server on its
link, and watch on the gateway (`netlab sh gw tcpdump -i eth1 -en port
67`) to see the DISCOVER arrive with `giaddr` set.

`netlab check 14.1` runs the exchange, the malformed-reply cases, the NAK
and silent-server cases, and the relay, then asks what you saw.

## Review questions

<details><summary>Why is the DHCPREQUEST broadcast when the client has already chosen one server?</summary>

So the servers it did *not* choose find out. Each offer reserves an
address; a server that sees a broadcast REQUEST naming another server
(option 54) knows its own offer was declined and releases it. If the
REQUEST were unicast to the chosen server, the others would hold their
offered addresses until they timed out, wasting the pool. The broadcast is
a single message that says "yes" to one server and "no" to all the rest.
</details>

<details><summary>You run minidhcp without setting the broadcast flag and it never gets a lease, though tcpdump shows the OFFER arriving at eth0. Why?</summary>

Without the flag the server unicasts the OFFER to the address it is
offering — `yiaddr` — at the Ethernet level using an ARP entry it made
itself. The frame reaches `eth0`, but the IP layer sees a destination
address the interface does not hold (it holds none yet) and drops the
packet as a martian; `nstat` shows `IpInAddrErrors` climb. The socket
never sees it. The broadcast flag tells the server to send to
255.255.255.255 instead, which the stack accepts.
</details>

<details><summary>A rogue DHCP server on the LAN answers every DISCOVER. What is the worst it can do, and what stops it?</summary>

Everything it hands out is a value the client will trust: it can set itself
as the default gateway (and see or alter all off-link traffic), as the DNS
server (and answer any name however it likes), or hand out a bogus mask so
the client misroutes. It wins whenever its OFFER arrives first, which on a
quiet LAN it often can. Nothing in DHCP stops it — the protocol has no
authentication. The defence is in the switch: *DHCP snooping* lets only a
trusted port send OFFER/ACK and drops server messages from any other,
which is why that feature exists on managed switches.
</details>

## Going deeper

- RFC 2131 (DHCP) and RFC 2132 (options); RFC 1542 for the relay agent's
  handling of `giaddr` and `hops`
- `busybox udhcpc` is a small, readable client; glibc-free and close to
  what you wrote. `dhclient -d -v eth0` shows the exchange with full
  logging
- `isc-dhcp-server` and `dnsmasq --dhcp-range=...` as reference servers;
  `dnsmasq`'s `SIOCSARP` trick is in `netlink.c`/`dhcp.c`
- DHCP snooping, Option 82 (relay agent information), and the switch-side
  defences; and DHCPv6 (RFC 8415), which is a different protocol over
  UDP 546/547 and multicast, not broadcast
- `AF_PACKET` with a BPF program, as `dhclient` uses it, for a client that
  does not need `SO_BINDTODEVICE` because it bypasses the IP stack entirely
