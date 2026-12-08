# 7.2 IP multicast and IGMP

## Why this matters

Broadcast reaches everyone, wanted or not, and stops at the first router.
Multicast is the selective form: a sender addresses a *group*, and the
network delivers to the hosts that asked for that group. It is how IPTV
and camera streams, market data feeds, cluster heartbeats, industrial
publish/subscribe protocols and nearly all service discovery (mDNS, SSDP,
lab 7.5) are carried, and IPv6 uses it for everything IPv4 did with
broadcast, neighbour discovery included.

For a C programmer the API has more traps per line than any other part of
sockets: what you bind to, which interface you name, and three defaults
(TTL, loopback, interface selection) each decide silently whether
anything arrives. Most "multicast does not work" reports are one of those,
and you can tell which from a capture and one `ip maddr`.

## Concepts

**Group addresses.** 224.0.0.0/4 (first byte 224 to 239) is reserved for
multicast. Such an address never belongs to a host and never appears as a
source. Some ranges:

| Range | Use |
|---|---|
| 224.0.0.0/24 | link-local: never forwarded by a router. `.1` all hosts, `.2` all routers, `.22` IGMPv3 reports, `.251` mDNS |
| 232.0.0.0/8 | source-specific multicast |
| 239.0.0.0/8 | administratively scoped: private use, like 10.0.0.0/8 |

**Sending needs nothing special.** Any host can send a UDP datagram to a
group address; it does not have to be a member. What differs from unicast
is the choice of interface. A group address is not *on* any network, so
the routing table has no natural answer. Linux uses a route if one
matches (a default route does), and fails with `ENETUNREACH` if none
does. The proper way is to say which interface is meant
(`IP_MULTICAST_IF`), because "send this to the group" only has a meaning
per link.

**TTL 1 by default.** A multicast datagram leaves with TTL 1 unless the
program sets `IP_MULTICAST_TTL`. That keeps it on the link even where a
multicast router exists (lab 7.4). The TTL is the scope control of
multicast: a sender chooses how many routers its traffic may cross.

**Receiving means joining.** A host receives a group only after a program
joined it on an interface (`IP_ADD_MEMBERSHIP`). Joining does three
things:

1. The IP layer of that interface starts accepting datagrams for the
   group. Before, they are dropped on arrival.
2. The network card is told to accept the group's Ethernet address.
3. The host announces the membership on the link with **IGMP**, so that
   switches and routers know somebody there wants the group.

Membership belongs to an interface, not to the host: joining on eth0 says
nothing about eth1. The kernel counts the sockets that joined, and the
interface leaves when the last one does, including when the process just
exits or is killed.

**Group address to Ethernet address.** There is no ARP for multicast. The
destination MAC is computed: `01:00:5e`, then a zero bit, then the low 23
bits of the group address.

```
239.200.5.9   ->  ef c8 05 09   low 23 bits: 48 05 09   ->  01:00:5e:48:05:09
239.72.5.9    ->  ef 48 05 09   low 23 bits: 48 05 09   ->  01:00:5e:48:05:09
```

A group address has 28 variable bits and 23 of them fit, so 32 groups
share each Ethernet address. The network card therefore passes frames for
groups nobody on the host asked for (many cards use a hash filter and
pass still more), and the IP layer has to check the group again.

**What the socket is bound to decides what it is handed.** This is the
trap. The membership makes the *host* accept the group. Which *socket*
gets a datagram is the normal UDP lookup by destination address and port:

| Socket bound to | Receives |
|---|---|
| `0.0.0.0:port` | everything for that port: every group any program on the host joined, plus unicast and broadcast |
| `group:port` | datagrams addressed to that group only |

A receiver bound to the wildcard address prints another program's group
as if it were its own. Binding to the group address is the filter.

Several receivers of the same group on one host are normal (two players
showing one stream). All bind the same address and port, which needs
`SO_REUSEADDR` on each socket before `bind()`; each then gets its own
copy of every datagram, unlike unicast where one socket wins.

**Loopback.** By default a sender's own host gets a copy of what it sends
to a group, if a program there joined it on that interface
(`IP_MULTICAST_LOOP`, default 1). A program that both sends to and
receives from one group hears itself unless it turns that off or filters
by source.

**IGMP** (Internet Group Management Protocol, IP protocol 2) is spoken
between hosts and the nearest multicast router or switch, never further.
Every IGMP packet has TTL 1 and carries the Router Alert IP option, which
makes the IP header 24 bytes long.

| Version | Join | Leave | Query |
|---|---|---|---|
| IGMPv2 | report (type 0x16), sent *to the group* | leave (0x17) to 224.0.0.2 | 0x11 |
| IGMPv3 | report (0x22) to 224.0.0.22, holding group records | a report with a different record type | 0x11, longer |

Linux speaks version 3 unless it hears an older querier. A join is a
record "change to exclude mode, no sources" (record type 4: receive the
group from everybody); a leave is "change to include mode, no sources"
(type 3: receive it from nobody). Because IGMP runs over unreliable IP,
each change is sent twice. A **querier**, a router or switch, asks
periodically who still wants what, and members answer; that keeps the
state alive and is the subject of lab 7.3. No report is ever sent for
224.0.0.1, which every host belongs to.

**IPv6** has the same design with other names: groups are `ff00::/8`, the
MAC is `33:33` plus the low 32 bits, and IGMP's job is done by MLD
(Multicast Listener Discovery), which is part of ICMPv6.

## In the kernel and in C

```c
struct ip_mreqn {
    struct in_addr imr_multiaddr;   /* the group */
    struct in_addr imr_address;     /* interface by its address, or */
    int            imr_ifindex;     /* interface by index (wins if non-zero) */
};
```

- All options are at level `IPPROTO_IP` (0): `IP_MULTICAST_IF` 32,
  `IP_MULTICAST_TTL` 33, `IP_MULTICAST_LOOP` 34, `IP_ADD_MEMBERSHIP` 35,
  `IP_DROP_MEMBERSHIP` 36. The membership calls also accept the older
  8-byte `struct ip_mreq`, which has no index field; the kernel tells the
  two apart by `optlen`. `if_nametoindex()` gives the index.
- `IP_ADD_MEMBERSHIP` → `ip_mc_join_group()`. `ip_mc_find_dev()` picks the
  interface: by index, else by address, else by a route lookup for the
  group, and that last one is why a join with neither fails with `ENODEV`
  on a host without a matching route. The socket gets a
  `struct ip_mc_socklist` entry and the interface's `struct in_device` a
  `struct ip_mc_list` (`ip_mc_inc_group()`), reference-counted.
- `igmp_group_added()` programs the device filter: `ip_eth_mc_map()`
  computes the MAC and `dev_mc_add()` hands it to the driver's
  `ndo_set_rx_mode()`. Then the report is scheduled; the number of
  repetitions is `net.ipv4.igmp_qrv` (2).
- State is visible in `ip maddr show` and `/proc/net/igmp`. The version
  can be pinned per interface with `force_igmp_version`.
- Closing the socket runs `ip_mc_drop_socket()`, which leaves every group
  the socket had joined. A crash or `kill -9` therefore still produces the
  IGMP leave.
- Input: the route lookup for a multicast destination asks
  `ip_check_mc_rcu()` whether the receiving interface is a member, and
  drops the packet if not (unless the host is a multicast router).
  `__udp4_lib_mcast_deliver()` then walks all sockets matching the
  destination address and port. `ip_mc_sf_allow()` is the per-socket
  test: a socket that has not itself joined the group still gets the
  datagram while its `IP_MULTICAST_ALL` option is 1, the default. That is
  the wildcard-bind behaviour from the table above.
- Output: `udp_sendmsg()` takes the outgoing interface and source address
  from the socket's `mc_index` / `mc_addr` (set by `IP_MULTICAST_IF`) when
  the destination is multicast, and the TTL from `mc_ttl`.
  `ip_mc_output()` makes the looped-back copy.
- In a disassembler: `setsockopt(fd, 0, 35, p, 8)` or `(…, 12)` is a
  join; the group is the first four bytes of the buffer, often a constant
  with a first byte from `e0` to `ef`, or a string passed to
  `inet_addr()` / `inet_pton()`. `setsockopt(fd, 0, 33, …)` with a value
  above 1 means the author expected routers. A `bind()` to four zero bytes
  next to a join is the wildcard-bind case: check whether the code
  compares the destination or trusts whatever arrives on the port.
  Protocol-independent code uses `MCAST_JOIN_GROUP` (42) with a
  `struct group_req` instead.

## Lab

```
 h1 .1 --+                    h2 eth1 .2 ---- sw2 ---- h4 .4
 h2 .2 --+-- sw1                         10.7.20.0/24
 h3 .3 --+   10.7.2.0/24      (h2's eth0 is on sw1)
```

`netlab status` prints the group and the UDP port for this run. No host
has a default route or a route for multicast addresses.

1. On h2, before anything runs: `ip maddr show dev eth0` and
   `cat /proc/net/igmp`. Which groups is the interface already in, and
   which Ethernet addresses belong to them?
2. On h1, send a datagram to the group with one line of Python or with
   bash's `/dev/udp/GROUP/PORT`. Which error do you get, and what does
   `ip route get GROUP` say?
3. **Write `mcsend`.** Implement `send_to_group()` in `mcsend.c`: name the
   interface, set the TTL, send. Run it on h1 with
   `tcpdump -leni eth0 udp` running on h2:

   ```
   netlab sh h1 ./bin/mcsend eth0 GROUP PORT 1 hello
   ```

   Nobody has joined, yet the capture on h2 shows the frame. How did it
   get there, and what does h2's kernel do with it? Check the destination
   MAC against your own calculation.
4. **Write `mcrecv`.** Implement `open_receiver()` and `leave_group()` in
   `mcrecv.c`. Start `tcpdump -lvni eth0 igmp` on h2, then:

   ```
   netlab sh h2 ./bin/mcrecv eth0 GROUP PORT 3
   ```

   Read the IGMP packets: destination, TTL, header length, record type,
   and how many there are. Look at `ip maddr show dev eth0` again.
5. Send three datagrams from h1 and h3 with different TTLs. What does
   `mcrecv` print, and what happens on the wire when it exits?
6. Start two receivers on h2 for the same group and port. If the second
   fails, read its error and fix `open_receiver()`. Send once: who gets
   the datagram?
7. Work out this group's *twin*: the group whose second byte is 128
   lower. Compute both Ethernet addresses. Run one `mcrecv` for the group
   and one for the twin, same port, and send to each in turn. Each
   receiver must print only its own group. Then send a unicast datagram to
   h2's address and that port. If a receiver prints something that was
   not sent to its group, look at what it is bound to.
8. Run `mcrecv` on h2's eth1 and send from h4, and from h1. Then run it on
   eth0 and send from h4. What does that say about what a membership
   belongs to?
9. Start a receiver that waits for many datagrams and kill it with
   `kill -9`. Does the host still announce that it left?
10. Run `mcsend` on h2 itself while a receiver runs there. Why does the
    receiver get the datagram, and does the frame also leave on the wire?

Then run `netlab check`.

## Review questions

<details><summary>A receiver joins 239.1.2.3 and binds to 0.0.0.0:5000. It works in testing and prints garbage in production. What happened?</summary>

In production another program on the same host joined a different group
that uses port 5000 too (or something sends unicast or broadcast to that
port). The host accepts those datagrams because of the other program's
membership, and the UDP lookup hands them to every socket whose bound
address and port match. The wildcard address matches all of them. Bind to
the group address and the port; then only datagrams addressed to that
group match. Clearing `IP_MULTICAST_ALL` is the other way on Linux.
</details>

<details><summary>A sender on a machine with two network cards reports success from every sendto(), and no receiver ever gets a datagram. What do you check?</summary>

Which interface the datagrams leave by: capture on both. Without
`IP_MULTICAST_IF` the kernel takes the interface from the routing table,
usually the one with the default route, and that may not be the link the
receivers are on. Then the TTL: with the default of 1 the datagrams do not
get past the first router, if the receivers are beyond one. `sendto()`
succeeds in both cases, because the datagram was sent.
</details>

<details><summary>Why can a network card not filter multicast exactly, and where is the exact check?</summary>

The Ethernet address holds only 23 of the 28 variable bits of the group
address, so 32 groups look the same to the card. Many cards do not even
compare addresses but hash them into a small bit table, which passes
unrelated addresses too. A capture puts the card in promiscuous mode and
bypasses the filter altogether. The exact check is in the IP layer, which
compares the destination with the list of groups joined on the receiving
interface, and after that in the socket lookup.
</details>

<details><summary>A program joins a group and is then killed with SIGKILL. It never called IP_DROP_MEMBERSHIP. Does the network keep sending it the stream?</summary>

Not for long, and usually not at all. Memberships belong to the socket;
when the process dies the kernel closes its sockets, and closing a socket
leaves every group it had joined. If it was the last member on that
interface, the kernel sends the IGMP leave itself. If even that is lost
(the host loses power), the switch or router stops after the membership
times out, because nobody answers its queries for the group any more.
</details>

<details><summary>What do IP_MULTICAST_TTL, IP_MULTICAST_LOOP and IP_MULTICAST_IF default to, and which symptom does each default cause?</summary>

TTL 1: the traffic stays on the link, so receivers behind a multicast
router get nothing. Loop 1: a program that sends to a group it has joined
receives its own datagrams. Interface unset: the routing table chooses,
which gives the wrong link on a multi-homed host and `ENETUNREACH` on a
host with no matching route.
</details>

## Going deeper

- RFC 1112 (host extensions for IP multicasting, including the MAC
  mapping), RFC 2236 (IGMPv2), RFC 3376 (IGMPv3), RFC 2365
  (administratively scoped addresses), RFC 3810 (MLDv2)
- `man 7 ip`: `IP_ADD_MEMBERSHIP`, `IP_MULTICAST_IF`, `IP_MULTICAST_ALL`,
  `IP_ADD_SOURCE_MEMBERSHIP` (receive a group from chosen sources only)
- `net/ipv4/igmp.c` (`ip_mc_join_group`, `igmp_group_added`,
  `ip_mc_sf_allow`, `ip_check_mc_rcu`), `net/ipv4/udp.c`
  (`__udp4_lib_mcast_deliver`), `include/net/ip.h` (`ip_eth_mc_map`)
- `Documentation/networking/ip-sysctl.rst`: `igmp_qrv`,
  `force_igmp_version`, `igmp_max_memberships`
- The IANA "IPv4 Multicast Address Space Registry": which group belongs to
  which protocol, useful when a capture shows a group you do not know
