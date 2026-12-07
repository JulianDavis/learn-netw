# 10.5 VRF and dummy interfaces

## Why this matters

A router has one routing table, so an address means one thing. That
stops being enough quickly: a provider's router carries several
customers who all use 10.0.0.0/8; a device has a management port that
must never forward production traffic, nor be reachable from it; a
gateway has two uplinks with two default routes that must not mix.

Module 5 solved such cases one at a time with policy rules. Network
namespaces solve them by making several complete, separate stacks. A
**VRF** (virtual routing and forwarding instance) is the tool in
between, and the one routers have used for decades: one stack, one set
of processes, several routing tables, and every interface assigned to
exactly one of them. Management VRFs on switches and network operating
systems built on Linux, multi-tenant routers and MPLS VPN edges are all
this.

The lab's second subject is the smallest device there is. A **dummy**
interface does nothing at all, and that is its use: a place to put an
address that belongs to the box rather than to a cable.

## Concepts

**A VRF is a device with a table.** `ip link add red type vrf table 10`
creates an interface `red` associated with routing table 10. Enslaving
an interface to it (`ip link set eth0 master red`) puts that interface
into the routing domain:

```
            VRF red (table 10)                 VRF blue (table 20)
        eth0            eth1                eth2            eth3
         |               |                   |               |
       red-a           red-b               blue-a          blue-b
   10.10.7.2/24     10.10.8.2/24       10.10.7.2/24     10.10.8.2/24
```

- Packets arriving on eth0 or eth1 are looked up in table 10, and only
  there the routes of eth0 and eth1 exist. eth2 and eth3 can carry the
  same subnets without conflict, because their routes are in table 20.
- The connected routes of an enslaved interface, and the *local* routes
  for its own addresses, live in the VRF's table, not in `main` and
  `local`. The router's address 10.10.7.1 therefore exists twice, once
  per VRF, as two unrelated addresses.
- Interfaces that are in no VRF form the **default VRF**: the ordinary
  tables.

**How the lookup gets to the right table.** Creating the first VRF adds
one policy rule:

```
0:      from all lookup local
1000:   from all lookup [l3mdev-table]
32766:  from all lookup main
32767:  from all lookup default
```

The `l3mdev` rule means: if the packet's interface (incoming, or the one
a socket is bound to) belongs to a layer-3 master device, use that
master's table. One rule serves all VRFs. Note the order: a lookup that
finds nothing in the VRF's table continues with the next rules and may
match a route in `main`. A VRF that must be closed gets an explicit last
resort in its table:
`ip route add table 10 unreachable default metric 4278198272`.

**Local processes.** A socket belongs to a VRF if it is bound to the VRF
device (`SO_BINDTODEVICE`, the option that binds to any interface).
Then its outgoing lookups use the VRF's table, and it receives only what
arrives in that VRF. `ping -I red`, `ip vrf exec red CMD`, and the VRF
options of daemons do this.

A socket bound to nothing is in the default VRF. Whether such a socket
also accepts what arrives in a VRF is a sysctl:
`net.ipv4.tcp_l3mdev_accept` and `udp_l3mdev_accept`, both 0 by
default. With 0, a connection arriving in VRF red to an unbound listener
is refused, as if nothing were listening. With 1, one listener serves
all VRFs, and each accepted connection is bound to the VRF it arrived
in. That is convenient for a management daemon and dangerous for the
same reason: the service is now reachable from every customer.

**What a VRF separates and what it does not.**

| | Network namespace | VRF |
|---|---|---|
| Routing tables | separate | separate |
| Interfaces | each in one namespace | each in one VRF, all visible to `ip link` |
| Sockets, processes | per namespace | shared; a process can use any VRF by binding |
| Netfilter rules, conntrack | per namespace | shared (rules can match the VRF as an interface) |
| Overlapping addresses | yes | yes |
| Moving a route between domains | needs a veth pair | a route whose device is in another VRF ("route leaking") |

Neighbour tables are per interface in any case, so they are separated
too. A VRF is the lighter tool when one control plane (one routing
daemon, one SSH server, one SNMP agent) must see all domains; a
namespace when the domains must not see each other at all.

**Dummy interfaces.** A dummy is an interface with no other end: what is
sent to it is discarded, nothing is ever received from it, and its link
is always up. An address on it is a local address of the host like any
other, reachable through whichever real interface a packet arrives on
(given routes to it). Routers put their "loopback" or router-ID
addresses there. An address on eth0 lies in eth0's subnet: when that
link fails, the rest of the network loses its route to the subnet, and
with it to the address, although the router may be reachable another
way; and when eth0 is set down or removed, the address goes with it. A
/32 on a dummy depends on no link. It stays usable as long as any path
to the box exists and the others have a route to it.
Unlike `lo`, a dummy can be enslaved to a VRF, there can be as many as
needed, and each is a separate interface for rules.

## In the kernel and in C

- `drivers/net/vrf.c`. A VRF is a `net_device` whose `l3mdev_ops`
  (`struct l3mdev_ops`: `l3mdev_fib_table`, `l3mdev_l3_rcv`,
  `l3mdev_l3_out`, `l3mdev_link_scope_lookup`) make it a "layer-3 master
  device". Enslaving sets the slave's `IFF_L3MDEV_SLAVE` flag and its
  master pointer. The VRF device itself shows
  `<NOARP,MASTER,UP,LOWER_UP>`.
- The rule is an ordinary `struct fib_rule` with its `l3mdev` flag set
  (netlink attribute `FRA_L3MDEV`). `fib_rules_lookup()` reaches it and
  calls `l3mdev_fib_rule_match()`, which takes the flow's interface
  index (`flowi_oif` or `flowi_iif`), finds the master with
  `l3mdev_master_ifindex()`, and returns that master's table id.
- Receive: `ip_rcv_finish()` calls `l3mdev_ip_rcv()`,
  which for a slave ends in `vrf_ip_rcv()`: `skb->dev` and `skb_iif`
  are switched to the VRF device, so that the socket lookup and rules
  see the packet as arriving "on red". Socket lookup
  (`inet_lookup_listener()`, `compute_score()`) compares the socket's
  `sk_bound_dev_if` with the packet's device and its master
  (`inet_sk_bound_dev_eq()`); `tcp_l3mdev_accept` relaxes that match
  for unbound sockets.
- Local routes: when an address is added to an enslaved interface,
  `fib_add_ifaddr()` asks `l3mdev_fib_table()` for the table and puts
  the `local` and broadcast routes there. `ip route show table 10`
  shows them next to the connected routes; `ip route show vrf red` is
  the same table without the local entries.
- Enslaving an interface that is already up takes it down and up again
  so that its routes are recreated in the new table. Addressing after
  enslaving avoids surprises.
- From C: `setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "red", 4)` before
  `connect()` or `bind()`. `ip vrf exec` achieves the same for a
  program that knows nothing about VRFs by attaching a small BPF program
  to a cgroup, which sets `sk_bound_dev_if` on every socket the
  processes in it create.
- Tools: `ip vrf show`, `ip -br link show type vrf`,
  `ip link show vrf red`, `ip route show vrf red`,
  `ip neigh show vrf red`, `ip route get 10.10.8.2 vrf red`, and
  `ip rule show` for the l3mdev rule.
- The dummy driver is `drivers/net/dummy.c`, about 150 lines:
  `dummy_xmit()` counts the packet and frees it. The interface has
  `IFF_NOARP` and never loses carrier. `ip link add NAME type dummy`.
- In firmware and on network operating systems: a `mgmt` VRF holding
  the management port, with SSH, SNMP and NTP either started through
  `ip vrf exec mgmt` or relying on `tcp_l3mdev_accept=1`. Which of the
  two it is decides whether those daemons are reachable from the
  data-plane ports, so read the init scripts and
  `/proc/sys/net/ipv4/tcp_l3mdev_accept` before trusting the separation.
  In a binary, `setsockopt` with level 1 (`SOL_SOCKET`; 0xffff on MIPS) and option 25
  (`SO_BINDTODEVICE`) and a short string argument is a socket being tied
  to an interface or VRF.

## Lab

```
            red-a  10.10.7.2 ---- eth0 +------+ eth1 ---- red-b  10.10.8.2
                                       |  r1  |
            blue-a 10.10.7.2 ---- eth2 +------+ eth3 ---- blue-b 10.10.8.2
```

One router, two customers who use the same two networks. Each host's
default route points to `.1` of its network, an address r1 does not
have yet. Every host greets on TCP port 8080 with its own name, so you
can tell *which* 10.10.8.2 you reached. r1 runs a management service on
port 2222. `netlab status` has the probe command.

1. Try it without VRFs first: give eth0 the address 10.10.7.1/24 and
   then eth2 the same. What does `ip route` on r1 show, and which host
   answers a ping to 10.10.7.2? Remove the addresses again.
2. **Create the VRFs** `red` (eth0, eth1) and `blue` (eth2, eth3) with
   two different table numbers, bring them up, enslave the interfaces,
   then add the addresses: `.1/24` of the respective network on each of
   the four interfaces.
3. Read the result: `ip rule show`; `ip route show vrf red`;
   `ip route show table <red's table>` (what is there in addition?);
   `ip route show table local` (what is *not* there any more?).
4. From red-a, probe 10.10.8.2 port 8080; from blue-a the same. Who
   greets?
5. From r1 itself, ping 10.10.8.2. Then `ping -I red 10.10.8.2` and
   `ping -I blue 10.10.8.2`, with a capture on red-b. Why does the plain
   ping fail? Try `ip vrf exec red ping 10.10.8.2` as well.
6. **A router address for red.** Create a dummy interface, enslave it
   to red, and give it 10.10.255.1/32. red-a and red-b must be able to
   ping it; blue's hosts must not. On which interface does red-b's
   request arrive, and which interface has the address? Look at how the
   address appears in red's table.
7. **Management.** From red-a, probe r1's port 2222 at 10.10.7.1. It is
   refused although the service is listening on 0.0.0.0. Find the sysctl
   and make it work. Then say what else you have just made reachable,
   and from where.
8. Can red-a reach blue-b? Read both tables and convince yourself, then
   think about how one route in red's table pointing at eth3 would
   change that.

Then run `netlab check`.

## Review questions

<details><summary>After enslaving eth0 (10.10.7.1/24) to VRF red, a daemon on the router that listens on 0.0.0.0:22 no longer answers hosts behind eth0. Nothing about the daemon changed. Why?</summary>

Packets arriving on eth0 are now handed to the socket lookup as arriving
on the VRF device red. A listening socket that is not bound to a device
belongs to the default VRF, and with `net.ipv4.tcp_l3mdev_accept` at
its default of 0 it does not match packets from a VRF: the kernel finds
no listener and answers the SYN with a reset. Either run the daemon in
the VRF (bind its socket to the VRF device, `ip vrf exec red ...`) or
set the sysctl to 1 to let unbound listeners accept from all VRFs.
</details>

<details><summary>On a router with VRFs, `ping 10.10.8.2` from the router itself fails, while forwarding between the two networks works. Explain.</summary>

Forwarded packets arrive on an enslaved interface, so their route lookup
matches the l3mdev rule and uses the VRF's table, which has the route.
The ping's socket is not bound to anything; its lookup has no VRF
interface to go by, skips the l3mdev rule, and reaches `main`, where
the route does not exist because the connected routes of enslaved
interfaces are in the VRF's table. `ping -I red` binds the socket to
the VRF device, and the lookup then uses table red.
</details>

<details><summary>Why do router operators put a /32 on a dummy or loopback interface and use that address for management and routing protocols, instead of an interface address?</summary>

An interface address belongs to that link's subnet. When the link
fails, the subnet is withdrawn from routing and remote peers lose
their route to the address, even if the router is perfectly reachable
over another link; when the interface is shut down or removed, the
address is gone altogether. A dummy interface is never down and its
/32 is part of no link's subnet. As long as some path to the router exists and the /32 is
known to the neighbours (announced by a routing protocol or set as a
static route), sessions to it survive link failures. It also gives the
router one stable identity.
</details>

<details><summary>A VRF's table has no default route. A packet arrives in that VRF for a destination the table does not know. Is it dropped?</summary>

Not necessarily. The l3mdev rule is one rule in the list; if the lookup
in the VRF's table finds no match, rule processing continues with the
following rules, and `main` comes later. If `main` has a default route,
the packet is forwarded by it, out of the VRF, which is a leak nobody
configured. A closed VRF needs a catch-all in its own table, usually
`unreachable default` with a very high metric so that any real default
route takes precedence.
</details>

<details><summary>When would you use network namespaces rather than VRFs to keep two customers apart on one box, and what do you give up?</summary>

When separation must cover more than routing: separate firewall
rulesets and connection tracking, separate sockets and port spaces,
processes that must not be able to see or bind into the other domain.
A namespace is a complete second stack. You give up the single control
plane: a routing daemon, an SSH server or a monitoring agent would have
to run once per namespace (or juggle descriptors opened in several),
and moving traffic between domains needs a veth pair and routing
instead of one leaked route.
</details>

## Going deeper

- `Documentation/networking/vrf.rst`: the design, the rule order (it
  recommends moving the `local` rule behind the l3mdev rule), the
  sysctls, and how applications bind
- `drivers/net/vrf.c`, `net/l3mdev/l3mdev.c`
- `man 8 ip-vrf`; `man 8 ip-link`, "VRF Type Support"
- `raw_l3mdev_accept`, and `ip vrf exec` with cgroup v2
- Route leaking between VRFs: `ip route add ... vrf red dev eth3`, and
  what the return path needs
- VRF-lite versus MPLS L3VPN (RFC 4364): the same per-customer tables,
  with labels carrying the VRF identity between routers; FRR's
  `vrf` configuration
- `drivers/net/dummy.c`; the `ifb` and `nlmon` devices for other things
  that need "an interface with nothing behind it"
