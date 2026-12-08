# 7.1 Broadcast: finding devices without knowing their addresses

## Why this matters

Everything so far was unicast: one sender, one receiver, an address known
in advance. But a device that has just been plugged in knows nobody. It
has no address (DHCP), does not know which MAC belongs to its gateway
(ARP), and the laptop that is supposed to configure it does not know the
device exists. Broadcast is the oldest answer: say it to everyone on the
link and see who replies.

Vendor "device finder" tools, DHCP, NetBIOS name lookup, Wake-on-LAN and
a long list of proprietary discovery protocols in cameras, PLCs, printers
and switches work this way. For someone who takes devices apart this is
the first protocol to look at: an unauthenticated request handler that any
host on the LAN can reach without knowing an address, and that often does
more than answer with a name.

## Concepts

**Three kinds of destination.** A unicast address names one interface. A
**broadcast** address means every host on a link. A multicast address
(lab 7.2) means every host that asked for it. IPv4 has two broadcast
forms:

| Form | Example | Meaning |
|---|---|---|
| limited | `255.255.255.255` | everyone on *this* link, whichever link that is |
| directed | `10.7.1.255` for `10.7.1.0/24` | everyone on that particular subnet: the subnet's highest address |

On Ethernet both are sent to the destination MAC `ff:ff:ff:ff:ff:ff`, which
every network card accepts and every switch floods to all ports of the
VLAN. That set of ports is the *broadcast domain*.

**Limited broadcast never crosses a router.** A router that receives a
packet for 255.255.255.255 treats it as addressed to itself and stops
there. This is by design: the address does not say which network is meant,
and forwarding it would make every broadcast global. It also raises a
question on a host with several interfaces: *which* link is "this link"?
Linux sends it out of the interface the routing table gives for it, in
practice the one with the default route. A program that wants another
link must say so by tying the socket to an interface. Discovery tools
that "do not find the device" on a laptop with a VPN or a second adapter
are usually sending to the wrong link.

**Directed broadcast** names a subnet, so it can be routed. A host that is
not on that subnet does not even know the address is a broadcast: it is
just an address reached via a gateway, and the packet travels as ordinary
unicast until the last router. That router knows, because the subnet is
attached to it. What it does then is a setting. Linux by default accepts
the packet for itself and does not put it on the LAN. With
`bc_forwarding` enabled it forwards it onto the LAN as a link-layer
broadcast.

Routers stopped forwarding directed broadcasts by default in the late
1990s because of the **smurf attack**: send one ICMP echo to a directed
broadcast address, with the victim's address as source, and every host on
that subnet replies to the victim. Linux hosts additionally ignore echo
requests sent to a broadcast address (`icmp_echo_ignore_broadcasts`). The
feature survives where it is needed, such as waking machines on another
subnet with Wake-on-LAN, and should be enabled only on the interfaces that
need it.

**Sending needs permission.** A socket may send to a broadcast address
only after `setsockopt(SO_BROADCAST)`; otherwise the send fails with
`EACCES`, even for root. The option changes nothing on the wire. It exists
so that a program cannot broadcast by accident, for example because a user
typed a broadcast address where a host was expected. Note that the kernel
can only refuse what it recognises: for a host on another subnet,
10.7.1.255 is an ordinary address and no option is needed.

**Receiving needs the right bind.** A UDP socket bound to `0.0.0.0:port`
receives unicast and broadcast datagrams for that port. A socket bound to
one of the host's unicast addresses receives only datagrams sent *to that
address*, so it never sees a broadcast. If several sockets on a host are
bound to the port, each gets a copy of a broadcast datagram.

**Answers are unicast.** The query went to everyone; each device answers
to the source address and port of the query, from its own address. The
asker therefore has to accept datagrams from addresses it never sent to,
and collect for a while, because it cannot know how many answers will
come. A host never answers a broadcast with an ICMP error: a datagram
broadcast to a port nobody listens on is dropped quietly by everyone.

**The cost.** Every host in the broadcast domain is interrupted by every
broadcast and has to carry the packet up its stack at least to the point
where it finds that nobody wants it. That is why large flat networks are
split into VLANs, and why IPv6 has no broadcast at all and uses multicast
for the same jobs.

## In the kernel and in C

- For every address configured on an interface the kernel adds entries of
  type `broadcast` to the `local` routing table (`fib_add_ifaddr()`).
  `ip route show table local` lists them. A route lookup that ends on one
  returns `RTN_BROADCAST`; the limited broadcast address is recognised
  directly (`ipv4_is_lbcast()`).
- Output: `ip_route_output_key_hash_rcu()` marks the route
  `RTCF_BROADCAST`. `udp_sendmsg()` then refuses with `-EACCES` unless the
  socket has `SOCK_BROADCAST` set, and `connect()` on a UDP socket makes
  the same test. No ARP is done for a broadcast route: the neighbour entry
  is created with the device's broadcast address as its hardware address
  (`arp_constructor()`).
- `SO_BROADCAST` is option 6 at level `SOL_SOCKET` (1). `SO_BINDTODEVICE`
  is 25: the value is the interface name, and the socket then sends and
  receives on that interface only; route lookups for it are restricted to
  that device.
- Input: `ip_route_input_slow()` finds that the destination is a broadcast
  address of the receiving host. If `IN_DEV_BFORWARD()` is true for the
  interface the packet arrived on, it builds a forwarding route; otherwise
  it delivers locally. `IN_DEV_BFORWARD` requires both
  `net.ipv4.conf.all.bc_forwarding` and the arriving interface's own
  `bc_forwarding` to be 1.
- UDP delivers a broadcast (or multicast) datagram to every matching
  socket, in `__udp4_lib_mcast_deliver()`, where a unicast datagram goes
  to exactly one.
- `icmp_send()` returns early for packets that were not addressed to the
  host itself at the link layer (`skb->pkt_type != PACKET_HOST`) or whose
  route is a broadcast or multicast one, which is why broadcasts never
  provoke ICMP errors.
- In a disassembler: `setsockopt(fd, 1, 6, &one, 4)` followed by a
  `sendto()` whose `sockaddr_in` holds `ff ff ff ff`, or an address
  computed as `ip | ~netmask` from `SIOCGIFADDR`/`SIOCGIFNETMASK` or
  `getifaddrs()`, is a discovery client. The other side, in firmware, is
  `bind()` to `INADDR_ANY` and a fixed port, `recvfrom()`, a comparison of
  the first bytes with a magic value, and a `sendto()` back to the address
  `recvfrom()` returned. Read what else that handler accepts: discovery
  protocols that also *set* things (an IP address, a password reset) with
  no more authentication than being on the LAN are common.

## Lab

```
            cam1  cam2  cam3
              |     |     |
 h1 eth0 ----+-- sw1 --+---- eth0 r1 eth1 ---------- far
 .10         10.7.1.0/24      .1      .1  10.7.10.0/24  .2
 h1 eth1 ---- sw2 ---- plc
 .10      10.7.3.0/24
```

Every device (the three cameras, the controller `plc`, and `far`) answers
the 8-byte datagram `DISCOVER` on UDP port 4000 with its name. Their
addresses change with every run. h1's default route points to r1.

1. On h1, look at `ip route show table local` and find the broadcast
   entries. Ask `ip route get 255.255.255.255` which interface a limited
   broadcast would use, and why that one.
2. From bash on h1 try `echo DISCOVER > /dev/udp/255.255.255.255/4000`.
   You are root. What is the error, and which call returned it?
3. **Write `bfind`.** Implement `open_socket()` and `collect()` in
   `bfind.c`, build with `make`, and run it while
   `tcpdump -leni eth0 udp port 4000` runs on cam1:

   ```
   netlab sh h1 ./bin/bfind 255.255.255.255
   ```

   In the capture, read the Ethernet and IP destination of the query and
   of cam1's answer.
4. Run `./bin/bfind 10.7.1.255`. What differs on the wire, what is the
   same?
5. The controller is on h1's other LAN. Find it with a limited broadcast,
   and then with a directed one. Why does the directed one not need the
   interface argument?
6. From far, run `bfind 10.7.1.255` with captures on both interfaces of
   r1. How far does the query get? Then remove `SO_BROADCAST` from your
   program for a moment and run it on far again: why is there no `EACCES`
   this time?
7. **Checked task.** Make r1 forward directed broadcasts for the camera
   LAN that arrive from far's side, and only those. far must then find the
   three cameras. Look at the query on cam1: which addresses does it carry
   at each layer?
8. Now think like an attacker somewhere beyond far. With what you built in
   lab 6.1, what could one datagram to 10.7.1.255 achieve? Try
   `ping -b 10.7.1.255` from h1 and explain why no camera answers.

Then run `netlab check`.

## Review questions

<details><summary>A discovery tool finds the device on a desktop PC but not on a laptop that is connected to the same switch and also to Wi-Fi. Why, and how should the tool be written?</summary>

The tool sends to 255.255.255.255 on an unbound socket, and the kernel
chooses the interface by the routing table: the one holding the default
route, here the Wi-Fi. The query goes out on the wrong link. A robust tool
enumerates the interfaces and sends one query per interface, either bound
to it (`SO_BINDTODEVICE`, or binding to the interface's address) or to
each interface's directed broadcast address, which the routing table
resolves to the right link by itself.
</details>

<details><summary>A device's discovery responder binds its socket to the device's own IP address and port 4000, and never answers broadcast queries. What is wrong?</summary>

A socket bound to a specific unicast address is only given datagrams whose
destination is that address. A broadcast is addressed to 255.255.255.255
or the subnet broadcast address, so the lookup does not match and the
datagram is dropped as if nobody listened. The responder must bind to
`INADDR_ANY` (or to the broadcast address) and, if it wants to answer only
on one interface, restrict itself with `SO_BINDTODEVICE`.
</details>

<details><summary>Why may a host send to 10.7.1.255 without SO_BROADCAST when it is not on that subnet?</summary>

Because it cannot know that the address is a broadcast address. Whether
`.255` is a broadcast depends on the prefix length of the destination
network, which only hosts and routers attached to it know; from elsewhere
it could just as well be a host in a /16. The sending kernel finds an
ordinary unicast route via its gateway and has nothing to refuse. Only the
last router sees a broadcast address, and decides there.
</details>

<details><summary>Describe the smurf attack and the two defaults that defeat it.</summary>

The attacker sends ICMP echo requests to the directed broadcast address of
a large subnet with the victim's address as source. If the subnet's router
forwards the packet as a broadcast, every host on the subnet answers the
victim: one packet in, hundreds out. Defaults against it: routers do not
forward directed broadcasts (`bc_forwarding` is 0), and hosts do not
answer echo requests that were sent to a broadcast address
(`icmp_echo_ignore_broadcasts` is 1). Filtering forged source addresses at
the network edge removes the third ingredient.
</details>

<details><summary>What does one broadcast cost a network of 2000 hosts, compared with a multicast for a group that 5 of them joined?</summary>

The switch floods both to every port unless it tracks group membership
(lab 7.3). The difference is at the hosts: a broadcast frame is accepted
by every network card and handed to every host's IP stack, which
processes it up to the socket lookup before discarding it, 2000 times. A
multicast frame for a group the host did not join is rejected by the
network card's filter or at the latest at the IP layer, before UDP is
involved, and only the 5 members do real work.
</details>

## Going deeper

- RFC 919 and RFC 922 (broadcasting, with and without subnets), RFC 2644
  (changing the default for directed broadcasts in routers), RFC 1122
  section 3.3.6 (what hosts must do with broadcasts)
- `man 7 socket` (`SO_BROADCAST`, `SO_BINDTODEVICE`), `man 7 ip`,
  `man 3 getifaddrs` (finding each interface's broadcast address)
- `Documentation/networking/ip-sysctl.rst`: `bc_forwarding`,
  `icmp_echo_ignore_broadcasts`
- `net/ipv4/route.c` (`ip_route_input_slow`,
  `ip_route_output_key_hash_rcu`), `net/ipv4/udp.c`
  (`__udp4_lib_mcast_deliver`)
- DHCP (RFC 2131) as the textbook user of limited broadcast: a client with
  no address sends from 0.0.0.0 port 68 to 255.255.255.255 port 67
- Wake-on-LAN's "magic packet", usually sent as a UDP broadcast
