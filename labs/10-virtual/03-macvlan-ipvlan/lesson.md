# 10.3 macvlan and ipvlan

## Why this matters

To put several containers, or several logical devices, on one physical
network, the classic construction is a bridge with a veth pair per
container (module 2). It works, but it is a whole software switch in the
path, and the host's physical interface has to become a bridge port.

Two lighter devices do the job without a bridge. A **macvlan** gives one
physical interface additional MAC addresses, each with its own
interface. An **ipvlan** gives it additional interfaces that all share
the one MAC address. Docker's `macvlan` and `ipvlan` network drivers,
Kubernetes CNI plugins, LXC, and a lot of firmware use them: a router
that presents several WAN connections with different MAC addresses on
one port, an appliance that gives each of its services its own address
on the management LAN.

They also come with two surprises that everyone meets once: the host
cannot talk to its own macvlan children, and some networks refuse to
carry more than one MAC address per port. This lab builds both kinds and
runs into both.

## Concepts

**macvlan: more MAC addresses on one NIC.** Each macvlan interface is
created on top of a parent ("lower") interface and has its own MAC
address. To the network it is simply another station on the same wire:

```
   namespace c1      namespace c2          host
   mv1 (MAC A)       mv2 (MAC B)           eth0 (MAC H)
        \                /                   |
         +---- macvlan --+-------------------+
                         |
                      the wire  ---- switch ---- peer
```

On transmit, a child's frames go out through the parent with the child's
source MAC. On receive, the parent looks at the destination MAC of each
incoming frame and hands it to the child that owns it; broadcasts go to
everyone. The children are usually moved into other namespaces, which is
the point: each container gets a real interface on the real LAN, with
its own MAC, its own DHCP lease, and no NAT.

**macvlan modes** decide what happens between children of the same
parent:

| Mode | Child to child | Use |
|---|---|---|
| `bridge` | delivered directly inside the host, without touching the wire | the usual choice |
| `private` | not delivered at all, not even if the switch sends it back | isolating tenants |
| `vepa` | sent out on the wire; arrives only if the external switch sends it back in on the same port ("hairpin" or reflective relay) | when the physical switch should see and police all traffic |
| `passthru` | one child only, which takes over the parent | handing a NIC to a VM |

**The host cannot reach its own macvlan children.** A frame the host
sends on eth0 goes to the wire; it is never looked up against the
children's addresses. A frame a child sends goes to the wire or to
sibling children, never up into eth0's own stack. Everyone else on the
LAN can reach the children; the host itself cannot. The standard remedy
is to give the host a macvlan interface of its own on the same parent
(a "shim"), with an address and routes to the children through it: then
host and children are siblings, and bridge mode connects siblings.

**ipvlan: more IP stacks behind one MAC.** An ipvlan child has the
parent's MAC address. Incoming frames are all addressed to that one MAC,
so the driver sorts them by *IP address*: each child registers the
addresses configured on it.

| Mode | Behaviour |
|---|---|
| `l2` | children do ARP and neighbour discovery themselves and appear as ordinary hosts on the LAN, which all happen to have the same MAC |
| `l3` | no ARP, no broadcast or multicast on the children; the parent's namespace acts as a router for them, and the outside needs routes to the children's addresses |
| `l3s` | as l3, with the packets also passing netfilter in the parent's namespace, so that connection tracking works |

**Choosing.**

| | macvlan | ipvlan |
|---|---|---|
| MAC addresses on the wire | one per child | one in total |
| Works behind port security, most Wi-Fi clients, many cloud networks | no | yes |
| DHCP server sees separate clients by MAC | yes | no (needs client IDs) |
| Parent in promiscuous mode | may be needed for many children | no |
| Children with the same IP on one parent | possible (bad idea) | refused |

A Wi-Fi client interface is the common case where macvlan fails: an
access point accepts frames only from the MAC address that
authenticated. Switch ports limited to one MAC and hypervisors that
filter by the VM's assigned MAC are the others. One parent cannot carry
both kinds at once.

## In the kernel and in C

- Both are created through rtnetlink like any link:
  `ip link add mv1 link eth0 type macvlan mode bridge`,
  `ip link add iv1 link eth1 type ipvlan mode l2`. `link eth0` becomes
  `IFLA_LINK`; the mode is `IFLA_MACVLAN_MODE` (`MACVLAN_MODE_PRIVATE`
  1, `MACVLAN_MODE_VEPA` 2, `MACVLAN_MODE_BRIDGE` 4,
  `MACVLAN_MODE_PASSTHRU` 8) or `IFLA_IPVLAN_MODE` (`IPVLAN_MODE_L2` 0,
  `IPVLAN_MODE_L3` 1, `IPVLAN_MODE_L3S` 2) inside `IFLA_INFO_DATA`.
  The child is created in the parent's namespace and then moved
  (`ip link set mv1 netns c1`); the parent stays where it is.
- macvlan is `drivers/net/macvlan.c`. Creating the first child
  registers an **rx_handler** on the parent
  (`netdev_rx_handler_register()`, the same hook a bridge or bond uses,
  which is why an interface can have only one of them).
  `macvlan_handle_frame()` looks the destination MAC up in a hash of the
  parent's children (`macvlan_hash_lookup()`), sets `skb->dev` to the
  child and returns `RX_HANDLER_ANOTHER`, so the frame is processed
  again as received on the child. Multicast and broadcast are queued and
  delivered to the children according to mode.
- Transmit is `macvlan_start_xmit()` → `macvlan_queue_xmit()`: in bridge
  mode, a frame whose destination is a sibling is delivered straight to
  that sibling's receive path; everything else is passed to the parent
  with `dev_queue_xmit()`. Nothing in that path delivers to the parent's
  own stack, which is the host-cannot-reach-children rule in code.
- The parent must receive frames for its children's MAC addresses. The
  driver adds each one to the parent's unicast filter (`dev_uc_add()`);
  a NIC whose filter is too small falls back to promiscuous mode.
- ipvlan is `drivers/net/ipvlan/`. `ipvlan_handle_frame()` is the
  rx_handler; `ipvlan_addr_lookup()` finds the child by the destination
  IPv4 or IPv6 address of the packet (or the target address of an ARP
  or neighbour solicitation) in a hash of `struct ipvl_addr`. Addresses
  enter that hash through address notifiers when you configure them on
  a child, which is where a duplicate is refused. In l3 mode the
  children are `IFF_NOARP` and transmit by doing a route lookup in the
  parent's namespace (`ipvlan_process_v4_outbound()`).
- In `ip -d link show`: `macvlan mode bridge` or `ipvlan mode l2` and
  the `@eth0` suffix (or `@if5` when the parent is in another
  namespace) naming the lower device.
- In firmware: look for `ip link add ... type macvlan` in init scripts,
  or a netlink message with the kind string `"macvlan"`. Routers use it
  for multiple PPPoE or DHCP sessions with distinct MAC addresses on
  one WAN port, and for "MAC clone" features. Each child is a separate
  interface for firewall rules, and that is a place where rules written
  for `eth0` silently do not apply.

## Lab

```
 host eth0 10.10.3.1 ---- sw1 ---- peer  10.10.3.9
 host eth1 10.10.4.1 ---- sw2 ---- peer2 10.10.4.9
```

You create four "containers" as network namespaces of your own, named
c1 to c4 (`ip netns add c1`). The lab knows these names: the checks look
inside them and `netlab down` removes them. Addresses are in
`netlab status`.

1. **macvlan.** On host, create two macvlan interfaces on eth0 in bridge
   mode, move one each into c1 and c2, give them 10.10.3.11/24 and
   10.10.3.12/24, bring them up (and `lo`). The `ip` commands that
   create and move the interfaces run in host's namespace:
   `netlab sh host ip link add ...`, then
   `netlab sh host ip link set mv1 netns c1`.
2. Ping peer from c1, and c2 from c1. On peer, look at the neighbour
   table after pinging host, c1 and c2: how many different MAC
   addresses?
3. From host, ping c1. It fails. Capture on peer while trying: does
   host's ARP request reach the wire? Does c1 see it?
4. **Make host reach c1 and c2** without changing eth0's address or
   breaking host's connection to peer: a macvlan interface for host
   itself, with a /32 address and host routes to the two children.
5. Recreate c1's and c2's interfaces in mode `private` and test c1 to c2
   and c1 to peer. Put them back in bridge mode afterwards.
6. **ipvlan.** On host's eth1, create two ipvlan interfaces in mode l2,
   move them into c3 and c4, with 10.10.4.11/24 and 10.10.4.12/24.
   Ping peer2 and each other. On peer2, compare the MAC addresses in
   the neighbour table for host, c3 and c4.
7. Try to give c4 the address c3 already has. What does the kernel say?
8. Recreate c3's interface in mode `l3` (all children of a parent must
   use the same mode, so remove c4's first). Look at its flags. Ping
   peer2 from c3 and c3 from peer2, and look at peer2's neighbour
   table. What would have to be configured, and where, to make this
   work? Restore l2 mode for the check.
9. Try to add a macvlan interface on eth1 while it has ipvlan children.

Then run `netlab check`.

## Review questions

<details><summary>A Docker host has containers on a macvlan network. Every machine on the LAN can reach the containers, except the Docker host itself. Why, and what is the usual fix?</summary>

macvlan passes a child's frames either to sibling children or down to
the wire, and the parent's own transmissions go to the wire without
being checked against the children's addresses. There is no path
between the parent interface's IP stack and the children, and an
ordinary switch will not send a frame back out of the port it came in
on. The fix is a macvlan interface for the host itself on the same
parent, in bridge mode, with an address and with routes to the
containers' addresses through it; host and containers are then
siblings.
</details>

<details><summary>Containers on a macvlan network work on a wired test machine and get no connectivity when the same setup is moved to a laptop on Wi-Fi. Explain.</summary>

Each macvlan child sends frames with its own source MAC. A Wi-Fi access
point only accepts frames from the MAC address of the associated,
authenticated station; frames with other source addresses are dropped
(and the 802.11 frame format has no room for a separate "real sender"
without special four-address mode). The same happens behind a switch
port with port security, or in clouds that filter by the instance's
MAC. ipvlan avoids it: all children use the parent's MAC.
</details>

<details><summary>How does an ipvlan parent decide which child gets an incoming frame, when all of them have the same MAC address?</summary>

By layer 3. The driver keeps a table of the IP addresses configured on
each child and looks up the packet's destination address (for ARP and
neighbour solicitations, the target address). That is also why two
children of one parent cannot have the same address, and why a child
cannot receive traffic for an address the driver does not know it has.
Broadcast and multicast go to all children in l2 mode.
</details>

<details><summary>In ipvlan l3 mode, a neighbour on the LAN cannot ping a child, although the child's address is in the LAN's subnet. What is missing?</summary>

In l3 mode the children do not answer ARP (they are NOARP devices) and
see no broadcasts. The neighbour sends an ARP request for the child's
address and nobody replies; its neighbour entry stays incomplete. The
model is that the parent's namespace is a router and the children are
networks behind it: the neighbour, or its gateway, needs a route to the
children's addresses via the parent's address (or the parent must
answer ARP on their behalf, proxy ARP). l2 mode is the one that behaves
like "more hosts on the LAN".
</details>

<details><summary>Why can an interface not be a bridge port and a macvlan parent at the same time?</summary>

Both work by registering the interface's single rx_handler, the
function that gets every received frame before the protocol stacks do.
A `net_device` has one such pointer. The bridge takes it when the
interface is enslaved; macvlan and ipvlan take it when the first child
is created; bonding and team take it for their slaves. Whoever is
second gets "Device or resource busy". Stacking is still possible in
the other order: a macvlan on top of a bridge device or a bond.
</details>

## Going deeper

- `Documentation/networking/ipvlan.rst`
- `drivers/net/macvlan.c`, `drivers/net/ipvlan/ipvlan_core.c`
- `man 8 ip-link`: "macvlan", "macvtap", "ipvlan" (the `source` mode of
  macvlan, which selects frames by source MAC; ipvlan's `private` and
  `vepa` flags)
- Docker's documentation of the macvlan and ipvlan network drivers,
  including 802.1Q trunk parents (`eth0.50`)
- 802.1Qbg (VEPA) and hairpin mode on switches;
  `bridge link set dev p1 hairpin on` is the Linux bridge's equivalent
- macvtap: a macvlan whose upper side is a TAP-style character device
  for a hypervisor (lab 10.2)
