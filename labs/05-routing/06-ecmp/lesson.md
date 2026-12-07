# 5.6 ECMP and failover

## Why this matters

One path between two networks is one thing that can break. Real networks
have several, and use them at once: equal-cost multipath (ECMP) spreads
traffic over parallel next hops, in data-centre fabrics, between a router's
two uplinks, and inside every large load balancer. It also changes what you
can observe. Two connections between the same hosts may cross different
routers, a traceroute may show a path no packet of your real connection
takes, and a capture on one router sees only part of the traffic. And
having two paths is worth nothing unless the router notices when one dies.
What Linux notices by itself is less than you would hope, and the gap is the
reason routing protocols exist.

## Concepts

**A multipath route** has several next hops for one prefix:

```
# ip route add 10.5.64.0/24 nexthop via 10.5.60.2 nexthop via 10.5.60.6
# ip route show 10.5.64.0/24
10.5.64.0/24
        nexthop via 10.5.60.2 dev eth1 weight 1
        nexthop via 10.5.60.6 dev eth2 weight 1
```

It is one route. Longest-prefix match finds it like any other, and then one
more step picks a next hop.

**Per flow, not per packet.** Sending alternate packets down alternate paths
would use both perfectly and wreck TCP: paths differ in delay, packets
arrive out of order, and TCP takes reordering for loss. So the router
computes a **hash** over fields that are the same for every packet of a
conversation and lets the hash choose. All packets of a flow follow one
path; different flows spread out. What goes into the hash is
`net.ipv4.fib_multipath_hash_policy`:

| Policy | Hashed fields | Consequence |
|---|---|---|
| 0 (default) | source and destination address | everything between two hosts takes one path |
| 1 | addresses, protocol, source and destination port | each connection is placed separately |
| 2 | like 0, but on the inner packet of a tunnel if there is one | |
| 3 | the fields selected in `fib_multipath_hash_fields` | |

The balance is statistical. Thirty-two flows over two paths come out
something like 17 and 15, not 16 and 16, and one large flow still occupies
one path alone. `weight` skews the shares: `weight 3` next to `weight 1`
gives the first next hop about three quarters of the flows.

Each router hashes for itself. The path of the replies is chosen by the
router at the other end, with the addresses and ports swapped, so the two
directions of a connection often cross different routers. Anything in the
middle that needs to see both directions, a stateful firewall or a NAT,
cannot simply be placed on one of the parallel paths.

`ip route get` shows the choice for a given flow:

```
ip route get 10.5.64.10 from 10.5.61.10 iif eth0 ipproto udp sport 40000 dport 9999
```

**When a path dies.** What a Linux router knows about a next hop without
help is the state of its own interface:

| Event | What the kernel does with the next hop |
|---|---|
| own interface set down (`ip link set down`) | marks it `dead`, stops using it; a single-path route through it is deleted |
| own interface loses carrier (cable pulled, peer powered off) | marks it `linkdown` and, by default, **keeps using it** |
| the same, with `ignore_routes_with_linkdown` = 1 | marks it `dead linkdown`, moves its flows to the others |
| anything further away fails | nothing: the link is up |

`net.ipv4.conf.<if>.ignore_routes_with_linkdown` (or `conf.all`) is off by
default, so out of the box a multipath route keeps sending its share of
flows into a link with no carrier. Set it before the failure: the kernel
re-divides the flows among the usable next hops at the moment a link
changes state, using the setting as it is then.

Carrier is a weak signal even when honoured. It says nothing if the two
routers are joined through a switch (the switch port stays up), if the
neighbour is running but has lost *its* onward link, or if it is up and
simply not forwarding. A next hop in any of those states swallows its share
of the traffic indefinitely.

Routes also do not come back the way they went. A static single-path route
is deleted when its interface goes administratively down and is not
restored when the interface returns; someone has to add it again.

**Routing protocols** close both gaps. Routers running one talk to their
neighbours continuously, so a neighbour that falls silent is detected
whatever the link state, and routes are computed from what the neighbours
report rather than typed in. Three designs cover nearly everything you will
meet:

| Kind | Examples | Idea | Transport |
|---|---|---|---|
| distance-vector | RIP | tell neighbours your distance to each prefix; believe the shortest | UDP 520 |
| link-state | OSPF, IS-IS | flood a description of your own links; everyone holds the same map and computes shortest paths on it | OSPF: IP protocol 89, multicast 224.0.0.5 |
| path-vector | BGP | exchange prefixes with the list of networks they crossed; choose by policy | TCP 179 |

OSPF and IS-IS run inside one organisation's network. BGP joins the
organisations (autonomous systems) and is what the internet's routing table
is made of. ECMP falls out naturally: when the computation finds two paths of
equal cost, both next hops are installed.

Hello timers in these protocols are seconds to tens of seconds. For faster
failure detection there is **BFD** (bidirectional forwarding detection,
RFC 5880, UDP 3784): two routers exchange tiny packets many times a second,
declare the path dead after a few are missed, and tell the routing protocol.

On Linux a routing daemon (FRR, BIRD) speaks the protocols and installs the
results with rtnetlink (lab 5.5), tagging them with its own protocol number,
which is why `ip route` shows `proto bgp` or `proto ospf`. The kernel only
forwards. Small devices without a daemon get by with a script that pings
through each uplink and rewrites routes when one stops answering, which is
what "multi-WAN failover" on consumer routers usually is.

## In the kernel and in C

- A route's next hops are an array of `struct fib_nh` inside the
  `struct fib_info`, each with a weight, flags and an `upper_bound`.
  `fib_rebalance()` (`net/ipv4/fib_semantics.c`) divides the 31-bit hash
  space among the usable next hops in proportion to their weights and
  stores each one's upper bound. Next hops flagged `RTNH_F_DEAD`, and
  `RTNH_F_LINKDOWN` ones when `ignore_routes_with_linkdown` is set, are left
  out.
- For a forwarded packet `ip_mkroute_input()` calls `fib_multipath_hash()`
  (`net/ipv4/route.c`) and then `fib_select_multipath()`, which returns the
  first next hop whose upper bound is not below the hash. Under policy 0 an
  ICMP error is hashed on the addresses of the packet quoted inside it, so
  that the error travels the same way as the flow it belongs to. The hash is
  keyed with a random value chosen at boot.
- Link events arrive through the netdevice notifier `fib_netdev_event()`:
  `fib_sync_down_dev()` sets the flags when an interface goes down or loses
  carrier, `fib_sync_up()` clears them, and both end with `fib_rebalance()`.
  That is why a changed sysctl takes effect at the next link event.
- The flags are `RTNH_F_DEAD` 1, `RTNH_F_ONLINK` 4, `RTNH_F_LINKDOWN` 16.
- With `net.ipv4.fib_multipath_use_neigh` = 1 the selection also skips next
  hops whose neighbour entry is not valid (module 3's states), a cheap extra
  liveness hint.
- Over netlink a multipath route carries no `RTA_GATEWAY`. It has one
  `RTA_MULTIPATH` attribute (9) holding a sequence of `struct rtnexthop`
  (`rtnh_len`, `rtnh_flags`, `rtnh_hops` which is the weight minus one,
  `rtnh_ifindex`), each followed by its own nested `RTA_GATEWAY`. Your
  `rtnl dump` from lab 5.5 prints such a route without a gateway.
- In a disassembler: routing daemons give themselves away by their sockets.
  `socket(AF_INET, SOCK_RAW, 89)` is OSPF, a TCP connection or listener on
  port 179 (`0x00b3`) is BGP, UDP 520 is RIP, UDP 3784 (`0x0ec8`) is BFD.
  Load-balancing code is a hash over a 5-tuple (look for jhash or siphash
  constants) followed by a modulo or a walk along a table of thresholds.

## Lab

```
                     .2  r2  .9
          10.5.60.0/30      10.5.60.8/30
 h1 ---- r1 .1                    .10 r4 ---- h2
          10.5.60.4/30      10.5.60.12/30
                     .6  r3  .13

 h1 10.5.61.10, r1 eth0 10.5.61.1        r4 eth2 10.5.64.1, h2 10.5.64.10
```

r1's eth1 leads to r2 and eth2 to r3; r4's eth0 leads to r2 and eth1 to r3.
r2 and r3 already know the way to both LANs. r1 and r4 know only their
connected networks.

To see where flows go, count packets arriving on eth0 of r2 and r3
(`ip -s link show dev eth0`, the RX line) before and after sending a batch.
From bash on h1, this sends 32 UDP datagrams to 32 ports, 32 flows:

```
for p in $(seq 5000 5031); do echo x > /dev/udp/10.5.64.10/$p; done
```

1. **Checked task.** Give r1 a multipath route to `10.5.64.0/24` over r2 and
   r3, and r4 one to `10.5.61.0/24`. Ping h2 from h1.
2. Send the batch and count. How are the flows divided? Ask r1 where it
   would send several flows with the `ip route get` command from Concepts,
   varying `sport`.
3. **Checked task.** Make r1 and r4 place each flow separately, and repeat
   step 2. Then capture on r2 and on r3 during a ping from h1 to h2: do the
   request and the reply cross the same router?
4. Change r1's route to weights 3 and 1 with `ip route replace`, count
   again, then set the weights back.
5. Kill r2 as a power cut would: `ip link set eth0 down` and
   `ip link set eth1 down` *on r2*. Look at `ip route show 10.5.64.0/24` on
   r1, send the batch, and count what reaches h2 (RX on h2's eth0).
6. Bring r2's links up again and look at `ip route` on r2: its routes are
   gone. Put them back:

   ```
   ip route add 10.5.61.0/24 via 10.5.60.1
   ip route add 10.5.64.0/24 via 10.5.60.10
   ```
7. **Checked task.** Make r1 and r4 stop using a next hop whose link has no
   carrier. Repeat steps 5 and 6 and compare what `ip route` shows and what
   arrives.
8. A failure r1 cannot see: on r2, take down only eth1, the link to r4.
   Look at r1's route, send the batch, count the arrivals, and capture on h1
   to see what r2 has to say about it. Restore r2 as in step 6.

Then run `netlab check`.

## Review questions

<details><summary>A user reports that one large download is slow although the router has two equal uplinks, both half empty. Is ECMP broken?</summary>

No. One TCP connection is one flow and hashes to one next hop; it can never
use more than one path's capacity. ECMP raises the total for many flows, not
the ceiling for one. Spreading a single flow needs something above IP that
opens several connections, or a protocol built for it such as multipath TCP.
</details>

<details><summary>You run traceroute twice to the same host and see different routers at hop 2. What is going on, and how do you trace the path of one particular connection?</summary>

Classic traceroute changes the destination port with every probe, so on a
router hashing on ports each probe is a different flow and may take a
different next hop. To follow one connection, keep the hashed fields fixed:
the same protocol, addresses and ports as the real traffic. Paris traceroute
and `traceroute -T -p <port>` with a fixed source port do this.
</details>

<details><summary>Why is a firewall on r2 that tracks connection state a problem in this lab's topology?</summary>

r1 chooses the path for one direction and r4 for the other, independently.
A connection whose requests cross r2 may have its replies cross r3. The
firewall on r2 then sees half a conversation: a SYN without the SYN-ACK, or
replies for a connection it never saw open, and drops them. Stateful devices
need both directions, so they sit where the paths join, or the hashing is
made symmetric.
</details>

<details><summary>r1 has ignore_routes_with_linkdown set, yet a third of its traffic towards h2 is being lost. Name two failures that produce this without any link going down.</summary>

The next router has lost its own onward link (or its routes) and is
discarding or rejecting what r1 sends it. Or the two routers are connected
through a switch and the far router has died: r1's port still has carrier
from the switch. In both cases r1's interface is up, so the kernel has no
reason to stop using the next hop. Detecting this takes a protocol that
exchanges packets with the neighbour: a routing protocol's hellos, or BFD.
</details>

<details><summary>What is the essential difference between how a distance-vector and a link-state protocol learn the network?</summary>

A distance-vector router knows only what its neighbours claim: "I can reach
prefix P at cost 3". It never sees the topology and must trust the sums. A
link-state router receives every router's description of its own links,
holds the complete map, and computes the paths itself. Link-state converges
faster and avoids the loops distance-vector is prone to, at the price of
more memory and computation.
</details>

## Going deeper

- RFC 2991 and RFC 2992 (multipath issues and the hash-threshold method),
  RFC 5880 (BFD), RFC 2328 (OSPFv2), RFC 4271 (BGP-4)
- `Documentation/networking/ip-sysctl.rst`: `fib_multipath_hash_policy`,
  `fib_multipath_hash_fields`, `fib_multipath_use_neigh`,
  `ignore_routes_with_linkdown`
- `man 8 ip-route` (`nexthop`, `weight`), `man 8 ip-nexthop` (next-hop
  objects and resilient groups, the newer way to build this)
- `net/ipv4/fib_semantics.c` (`fib_rebalance`, `fib_select_multipath`,
  `fib_sync_down_dev`), `net/ipv4/route.c` (`fib_multipath_hash`)
- The FRR and BIRD documentation, when you want to run the protocols
