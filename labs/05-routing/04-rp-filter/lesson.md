# 5.4 Reverse-path filtering and source address selection

## Why this matters

Routing looks at the destination address. Two mechanisms look at the
*source*, and both cause faults that are hard to see. Reverse-path filtering
makes a host discard a perfectly valid packet because of the interface it
arrived on, with no error and no log line unless you ask for one. Source
address selection decides which of a host's addresses goes into the packets
it originates, and gets it "wrong" on every multihomed device sooner or
later: the peer sees a connection from an address it does not expect, or
replies to an address it cannot reach. A device with two uplinks, a VPN, or
a management interface next to a data interface has both problems waiting.
The anti-spoofing side matters for security work too: it determines whether
forged source addresses get into a network at all.

## Concepts

**Spoofing and the reverse path.** Nothing in IP verifies a source address.
Any host can send a packet claiming to be from anyone, which is the basis of
reflection attacks and of fooling address-based access control. A router
cannot know who really sent a packet, but it can ask a cheap question: *if I
had to send a packet to this source address, would I send it out of the
interface this one arrived on?* If not, the packet came from a direction
where that source does not live. That test is **reverse-path filtering**
(RFC 3704), and on Linux it is the `rp_filter` sysctl:

| Value | Mode | A packet is accepted if |
|---|---|---|
| 0 | off | always |
| 1 | strict | the best route back to its source leaves by the interface it arrived on |
| 2 | loose | the source is reachable through *some* interface |

The setting exists per interface (`net.ipv4.conf.eth1.rp_filter`) and
globally (`net.ipv4.conf.all.rp_filter`), and the mode in force on an
interface is the **larger** of the two numbers. So `all` = 2 turns a strict
interface loose, and `all` = 0 leaves each interface to its own setting. The
kernel default is 0; many distributions ship 1 or 2. It is an IPv4 sysctl:
IPv6 has no equivalent, and filters by reverse path in the packet filter
instead.

A packet that fails the test is dropped silently. The evidence:

- the counter `TcpExtIPReversePathFilter` in `nstat` (the name is historical;
  it has nothing to do with TCP);
- with `net.ipv4.conf.all.log_martians=1`, a kernel log line such as
  `IPv4: martian source 10.5.42.2 from 10.5.40.10, on dev eth1`: the first
  address is the packet's destination, the second its source;
- `ip route get <dst> from <src> iif <interface>`, which runs the input
  route lookup including this test and fails where the packet would.

A **martian** is a packet whose source address cannot be right where it was
seen: loopback addresses arriving from the network, a multicast or broadcast
address as source, the host's own address coming in from outside, or a
source that fails the reverse-path test.

**Where strict mode breaks valid traffic.** Strict mode assumes routing is
symmetric: that packets from A arrive on the interface you would use to reach
A. On a host with one interface that is always true. It stops being true with
two uplinks, with asymmetric routing in the network, and on any multihomed
host whose addresses are reachable by different paths. The usual shape:

- the host has addresses on eth0 and eth1 and one default route, via eth0;
- a client somewhere else sends to the eth1 address, and the network delivers
  the packet to eth1;
- the route back to the client is the default route, via eth0;
- eth1 is not eth0. Strict mode drops the request.

Loosening the filter makes the symptom go away and leaves the reply leaving
by eth0 with eth1's address as its source: an asymmetric path that the next
strict filter or stateful firewall upstream may drop instead. The proper fix
is to make the routing symmetric: traffic *from* the eth1 address leaves by
eth1. That is a `from` rule and a second table (lab 5.3). The reverse-path
test runs through the same rules with the roles swapped, so the rule that
routes the replies also satisfies the filter.

**Which source address?** A host that originates a packet has to fill in a
source. In order:

1. If the program bound its socket to an address (`bind()`, `ping -I
   <address>`), that address.
2. If it is a reply (a TCP connection, an ICMP echo reply), the address the
   peer sent to.
3. Otherwise the kernel looks up the route for the destination first, and
   then takes the route's preferred source, the `src` attribute, if it has
   one.
4. Otherwise an address of the outgoing interface, preferring one in the
   same subnet as the next hop.

`ip route get <destination>` prints the choice as `src`. Connected routes get
a `src` automatically (`10.5.41.0/24 dev eth0 proto kernel scope link src
10.5.41.2`); for any other route you can set it:
`ip route replace default via 10.5.41.1 src 10.5.49.1`. The address must be
one the host owns, on any interface.

That last point is how **service addresses** work. A router or server is
given a /32 on its loopback interface and the network routes that address to
it over whichever links are up. The address belongs to the machine, not to a
link, so it survives the loss of any one interface. Connections the machine
originates should come from it too, which is what `src` is for.

Note what rule 3 implies: for an unbound socket the route is chosen *before*
the source address, so the source cannot influence the route.

## In the kernel and in C

- The test is `fib_validate_source()` / `__fib_validate_source()` in
  `net/ipv4/fib_frontend.c`, called from the input route lookup
  (`ip_route_input_slow()`, `__mkroute_input()`). It builds a `struct flowi4`
  with the packet's source as `daddr` and its destination as `saddr`, runs
  `fib_lookup()`, and in strict mode compares the resulting output device
  with the device the packet came in on. The mode comes from
  `IN_DEV_RPFILTER()`, which is the maximum of the `all` and per-interface
  values. Failures are logged by `ip_handle_martian_source()` and counted as
  `LINUX_MIB_IPRPFILTER`.
- Source selection for an unbound socket: `ip_route_output_key_hash_rcu()`
  (`net/ipv4/route.c`) fills an empty `fl4->saddr` from
  `fib_result_prefsrc()`, which returns the route's `fib_prefsrc`
  (netlink attribute `RTA_PREFSRC`, 7) or falls back to
  `inet_select_addr()` (`net/ipv4/devinet.c`).
- In C: a `connect()` on a UDP socket sends nothing, but performs the route
  lookup and fixes the source address. `getsockname()` afterwards returns
  it. The sequence `socket(AF_INET, SOCK_DGRAM, 0)`, `connect()` to some
  public address, `getsockname()` is the standard way for a program to ask
  "what is my outgoing address?", and it never emits a packet.
- A UDP server bound to `0.0.0.0` on a multihomed host answers from whatever
  address the route lookup picks, which may not be the address the client
  wrote to; the client then discards the reply. Correct servers either bind
  one socket per address or use `IP_PKTINFO`: enabled with
  `setsockopt(fd, IPPROTO_IP, IP_PKTINFO, ...)` (option 8), it delivers a
  `struct in_pktinfo` control message with each datagram (the interface and
  the address it was sent to), and the same structure passed to `sendmsg()`
  sets the source of the reply (`ipi_spec_dst`).
- In a disassembler: writes of `"0"`, `"1"` or `"2"` to
  `/proc/sys/net/ipv4/conf/*/rp_filter` in init code tell you the device's
  anti-spoofing stance. `setsockopt(fd, 0, 8, ...)` followed by
  `recvmsg()`/`sendmsg()` with control buffers is `IP_PKTINFO` handling. A
  UDP `connect()` followed directly by `getsockname()` and `close()` is the
  outgoing-address probe.

## Lab

```
                            eth1 10.5.41.1 ------ eth0 10.5.41.2
 c1 ------------ eth0   r1                                        srv
 10.5.40.10    10.5.40.1    eth2 10.5.42.1 ------ eth1 10.5.42.2
                                                  lo   10.5.49.1/32
```

srv is multihomed: two links to r1 and a service address on its loopback,
which r1 routes to it over the first link. srv has one default route, via
`10.5.41.1`, and filters strictly on both interfaces.

1. From c1, ping all three of srv's addresses. Which one fails?
2. Capture on srv's eth1 during the failing ping: the requests arrive. Read
   `nstat -az TcpExtIPReversePathFilter` on srv before and after. Turn on
   `net.ipv4.conf.all.log_martians` on srv and read the kernel log
   (`dmesg | tail`).
3. On srv, ask the kernel directly:
   `ip route get 10.5.42.2 from 10.5.40.10 iif eth1`, then the same with
   `iif eth0`.
4. Try the tempting fix: set `net.ipv4.conf.all.rp_filter` to 2 on srv. The
   ping works. Capture on both of srv's interfaces and find which one the
   replies leave by. Then set it back to 1; this is not the fix.
5. **Checked task.** With strict filtering still in force, make
   `10.5.42.2` answer, with the replies leaving by eth1. Repeat step 3 to
   see what changed.
6. Ping c1 from srv while capturing on c1. Which source address do the
   requests carry? Find the same answer without sending anything, using
   `ip route get 10.5.40.10` on srv.
7. **Checked task.** Connections that srv originates should come from its
   service address `10.5.49.1`. Change srv's routing so that they do, and
   check that the replies find their way back.
8. `ping -I 10.5.42.2 10.5.40.10` on srv, with captures on srv's two
   interfaces. Which link does it use now, and which of your changes decided
   that?

Then run `netlab check`.

## Review questions

<details><summary>conf.all.rp_filter is 0, conf.default.rp_filter is 1, and eth0 was created before either was set. What mode is eth0 in?</summary>

Whatever `conf.eth0.rp_filter` says. `default` is only the template copied
into an interface's settings when the interface is created; changing it
later does not touch existing interfaces. The mode in force is the larger of
`all` and the interface's own value.
</details>

<details><summary>Why does the `from 10.5.42.2` rule fix the reverse-path check for packets coming *from* c1?</summary>

The check asks how srv would send a packet back, so it looks up a route with
the roles reversed: destination c1, source `10.5.42.2` (the address the
request was sent to). That lookup matches the `from 10.5.42.2` rule, lands in
the table whose default route leaves by eth1, and eth1 is where the request
arrived. Symmetric, so it passes.
</details>

<details><summary>A device answers ping on its management address from the local subnet but not from other networks. Its default route points out of the data interface. Explain.</summary>

Local clients are covered by the connected route of the management subnet,
so the reverse path matches. A remote client's request arrives on the
management interface, but the route back to it is the default route out of
the data interface. With strict `rp_filter` the request is dropped on
arrival. Without it the reply leaves by the data interface with the
management address as source, and may be dropped further on.
</details>

<details><summary>Does loose mode protect against spoofed source addresses?</summary>

Hardly, on a host with a default route: every address is reachable through
some interface, so only sources with no route at all (or with a blackhole
route) are rejected. Loose mode is useful on routers without a default
route, and as a way to drop traffic *from* prefixes you have null-routed.
</details>

<details><summary>A program reports the wrong "local IP address" on a machine with a VPN up. It found the address with a UDP connect() and getsockname(). What did it actually measure?</summary>

The source address the kernel would use for the particular destination it
connected to: the result of a route lookup followed by source selection. With
a VPN up, that route leads into the tunnel, and the answer is the tunnel
address. There is no such thing as "the" local address on a multihomed host,
only an address per destination.
</details>

## Going deeper

- RFC 2827 / BCP 38 (ingress filtering), RFC 3704 (the strict, feasible and
  loose modes), RFC 1122 section 3.3.4 (multihoming, strong and weak host
  models)
- `Documentation/networking/ip-sysctl.rst`: `rp_filter`, `log_martians`,
  `accept_local`, `src_valid_mark`
- `man 7 ip` (`IP_PKTINFO`), `man 8 ip-route` (`src`)
- `net/ipv4/fib_frontend.c` (`__fib_validate_source`), `net/ipv4/devinet.c`
  (`inet_select_addr`)
