# 5.1 Forwarding and static routes

## Why this matters

A router is not a special kind of machine. It is a host with one sysctl
changed and a few more lines in its routing table, and every embedded Linux
box with two interfaces is one flag away from being one. This lab builds a
routed network from nothing, by hand, so that the three ways routing fails
become things you have caused and can recognise: a node that does not forward,
a route missing on the way out, and a route missing on the way *back*. The
third is the one that wastes afternoons, because the node you are sitting at
shows nothing but silence.

## Concepts

**Host or router.** When an IP packet arrives whose destination address is
not one of the node's own, a host drops it and a router looks the destination
up and sends the packet on. On Linux the difference is
`net.ipv4.ip_forward` (the same switch as `net.ipv4.conf.all.forwarding`).
It is 0 by default. Writing 1 to it also sets the per-interface
`conf.<if>.forwarding` flags, which decide whether packets *received* on that
interface may be forwarded.

A node with forwarding off drops transit packets silently. No ICMP error is
sent, and the only trace is a counter, `IpInAddrErrors`.

**What forwarding does to a packet.** The router:

1. looks the destination address up in its routing table (longest matching
   prefix, lab 5.2);
2. decrements the TTL and adjusts the header checksum to match;
3. resolves the next hop's MAC address (ARP, module 3) and sends the packet
   in a new Ethernet frame: source MAC its own outgoing interface,
   destination MAC the next hop.

The IP source and destination addresses do not change. The Ethernet header is
replaced at every hop. That is the whole division of labour between layer 2
and layer 3: MAC addresses get a frame across one link, IP addresses get a
packet across the network.

**A route** says "packets for this prefix go to that next hop":

```
ip route add 10.5.3.0/24 via 10.5.12.2
```

The next hop (`via`) must be a neighbour: an address on a network the router
is directly attached to. The kernel checks this when the route is added, and
refuses with `Error: Nexthop has invalid gateway.` otherwise. A route
therefore never describes a path. It names the next step, and trusts the
next router to know the step after that. Every router on the way makes its
own independent decision from its own table.

A router knows its **connected** networks automatically (the kernel adds
those routes with the address, lab 4.1). Everything else has to be told to
it, by an administrator (**static** routes, this lab) or by a routing
protocol (lab 5.6 looks at what those do). `ip route add` does not survive a
reboot; a real system puts the routes in its network configuration.

**Routing is hop by hop, and so is failure.** What the sender sees depends on
which node gave up:

| What is wrong | What happens to the packet | What the sender sees |
|---|---|---|
| sender has no matching route | never sent | `Network is unreachable`, at once |
| a node on the path does not forward | dropped silently | timeout |
| a router has no matching route | dropped, ICMP net unreachable (3/0) sent back | `Destination Net Unreachable` from that router |
| the last router gets no ARP answer | dropped after about 3 s, ICMP host unreachable (3/1) | `Destination Host Unreachable` |
| two routers point at each other | bounces until TTL is 0, ICMP time exceeded | `Time to live exceeded` |
| a router on the **return** path has no route | the request arrives; the reply is dropped, and the error goes to the *replier* | timeout |

**The return path is a separate problem.** A reply is a new packet with the
addresses swapped, routed independently by the same hop-by-hop process in the
other direction. Nothing makes it take the same path, or guarantees a path
exists. When a ping fails with no error, capture at the far end: if the
request arrives there, the forward path is fine and the fault is on the way
back.

This also covers addresses you might not think of as destinations. When a
router itself sends a packet, it uses the address of the interface the packet
leaves by as the source. A ping from r1 to a host three hops away leaves from
r1's address on the r1-r2 link, and fails unless the far routers have a route
to *that* small transit network.

**Default routes.** `default` is the prefix `0.0.0.0/0`: it matches
everything, and loses to every more specific route. A stub network's router
needs little else. But defaults only work when they point *towards* something
that knows more. If two routers use each other as default, a packet for a
network neither knows bounces between them until its TTL runs out, each
bounce costing both of them work. Every network needs at least one router
with no default route, where unknown destinations are rejected.

## In the kernel and in C

- Input: `ip_rcv_finish()` calls `ip_route_input_noref()`, which classifies
  the packet by a lookup on its destination. For one of the node's own
  addresses the result delivers the packet locally (`ip_local_deliver()`).
  Otherwise `ip_route_input_slow()` (`net/ipv4/route.c`) checks
  `IN_DEV_FORWARD()` on the receiving interface. With forwarding on and a
  matching route, the packet goes to `ip_forward()`. In every other case the
  packet is given an error route and lands in `ip_error()`: on a
  non-forwarding interface that counts `IpInAddrErrors` and frees the packet
  without a word; on a router with no matching route it counts
  `IpInNoRoutes` and sends the ICMP net unreachable.
- `ip_forward()` (`net/ipv4/ip_forward.c`) checks the TTL, the MTU
  (lab 4.4) and whether to send a redirect (lab 4.2), calls
  `ip_decrease_ttl()`, and passes the packet through the netfilter FORWARD
  hook to `ip_forward_finish()` and `dst_output()`. `IpForwDatagrams` counts
  them.
- A route is a `struct fib_info` (next hop, protocol, metrics) referenced by
  a `struct fib_alias` under its prefix in the table. `ip route` prints who
  installed it: `proto kernel` for connected routes, `proto static`,
  `proto ra`, `proto bgp`, and nothing for `proto boot`, which is what plain
  `ip route add` uses.
- Forwarding is switched from C by writing `"1"` to
  `/proc/sys/net/ipv4/ip_forward`, and routes are added with rtnetlink
  (lab 5.5) or, in old and embedded code, with
  `ioctl(fd, SIOCADDRT, &struct rtentry)`: request `0x890b`, with
  `rt_dst`, `rt_gateway` and `rt_genmask` as three `struct sockaddr` and
  `rt_flags` of `RTF_UP | RTF_GATEWAY` (`0x3`).
- In a disassembler: an `open`/`write` of the string
  `/proc/sys/net/ipv4/ip_forward`, or `system("echo 1 > ...")` in an init
  script, marks firmware that routes. `ioctl` with `0x890b` (`SIOCADDRT`) or
  `0x890c` (`SIOCDELRT`) is route manipulation the BusyBox `route` way.

## Lab

```
 h1 --------- r1 --------- r2 --------- r3 --------- h2
  10.5.1.0/24   10.5.12.0/30 | 10.5.23.0/30   10.5.3.0/24
 .10        .1   .1       .2 |  .1       .2   .1        .10
                             | 10.5.2.0/24 (.1)
                             h3 (.10)
```

Interfaces: r1 eth0 faces h1, eth1 faces r2. r2 eth0 faces r1, eth1 faces r3,
eth2 faces h3. r3 eth0 faces r2, eth1 faces h2. Each host already has a
default route to its router. r1, r2 and r3 have their addresses and nothing
else: no forwarding, no routes.

1. From h1, ping r1's far address `10.5.12.1`, then r2 at `10.5.12.2`. The
   first works without forwarding (why?). For the second, capture on r1's
   eth0 and eth1 and look at `nstat -az IpInAddrErrors` on r1.
2. Turn forwarding on, on r1 only, and ping `10.5.12.2` again. Capture on r2:
   does the request arrive? Why is there still no reply? Give r2 what it
   lacks and try again.
3. Ping h2 (`10.5.3.10`) from h1 and read the error. Which node sent it?
4. Build the forward path only: forwarding on all three routers, and routes
   towards `10.5.3.0/24` on r1 and r2. Ping h2 again while capturing on h2.
   The request arrives. Follow the reply: where does it die, and who is told?
5. **Checked task.** Finish the job. Every host must reach every other host,
   and each router must be able to ping the hosts behind the others (step 4's
   lesson, applied to the links between the routers). Use specific routes;
   you need at most three per router.
6. Read the TTL of h2's replies at h1 and account for it.
7. Make a loop on purpose: add `default via 10.5.12.2` on r1 and
   `default via 10.5.12.1` on r2, ping `10.5.99.1` from h1, and capture on
   r1's eth1 with `tcpdump -l -n -v -i eth1` to watch the TTL fall. Remove both defaults
   again before checking.

Then run `netlab check`.

## Review questions

<details><summary>h1 pings h2 and gets no answer and no error. A capture on h2 shows the request arriving and a reply leaving. What do you check next?</summary>

The return path, one router at a time: does each router between h2 and h1
have a route to h1's network? The router that lacks one drops the reply and
sends its ICMP error to h2, the source of the reply, so h1 never hears about
it. `ip route get 10.5.1.10` on each router finds it without sending anything.
</details>

<details><summary>Why does a route name only the next hop and not the whole path?</summary>

Each router decides independently from its own table, using only the
destination address. No router controls what the next one does, so a path
written into one router's table would be a wish, not a fact. Naming just a
neighbour keeps each table small and lets every router react locally when
something changes.
</details>

<details><summary>Hosts on both LANs can ping each other, but r1 cannot ping h2. Why?</summary>

r1's ping leaves from its address on the link towards r2, `10.5.12.1`. h2's
reply is addressed to that, and some router on the way back has no route for
`10.5.12.0/30`. Transit links need routes too if anything is ever to be sent
from, or to, the routers' own addresses on them, which includes the routers'
ICMP errors being answered or traced.
</details>

<details><summary>Which fields of a frame captured on r2's eth1 differ from the same packet captured on r1's eth0?</summary>

Both MAC addresses (each link has its own pair), the TTL (two lower, for r1
and r2), and the IP header checksum, which changed with the TTL. Addresses,
identification, payload and the ICMP or transport header are identical.
</details>

<details><summary>An embedded device has two interfaces and ip_forward is 0. Can traffic still pass through it from one network to the other?</summary>

Not by IP forwarding. It can if the two interfaces are bridged (layer 2,
module 2), or if a program on the device relays data between sockets: a
proxy, a VPN daemon, a port forwarder. Forwarding off only means the kernel's
IP layer will not do it.
</details>

## Going deeper

- RFC 1812 (requirements for IPv4 routers), especially section 5.2
- `man 8 ip-route`, `Documentation/networking/ip-sysctl.rst` (`ip_forward`,
  `conf/*/forwarding`)
- `net/ipv4/ip_forward.c`, `net/ipv4/route.c` (`ip_route_input_slow`,
  `ip_error`), `net/ipv4/ip_input.c`
