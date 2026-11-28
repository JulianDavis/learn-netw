# 3.1 ARP and the neighbour table

## Why this matters

An IP packet cannot leave a host until the kernel knows the *link-layer*
address of the next hop. On Ethernet that resolution is ARP, and the answers
live in the neighbour table. When an embedded box "can't reach the gateway"
even though the cable is fine and the route is right, the fault is almost
always here: no neighbour entry, a stale one, or a wrong one. Reading
`ip neigh` and knowing what each state means is the single highest-value
layer-2 debugging skill, and the neighbour table is also the thing an attacker
on your segment rewrites. This lab is the foundation for the next three.

## Concepts

**The problem.** You have an IPv4 address for the destination. The NIC can only
send a frame to a 6-byte MAC. ARP (Address Resolution Protocol, RFC 826) maps
one to the other for hosts on the same link.

**The on-link decision comes first.** Before resolving anything, the kernel
decides *who the next hop is* by consulting the route for the destination:

- destination is in a directly connected subnet → next hop is the destination
  itself; ARP for the destination's IP.
- destination is elsewhere → next hop is the gateway from the route; ARP for
  the *gateway's* IP, never the destination's.

So a host only ever ARPs for addresses on its own subnets. Get the subnet mask
wrong and the whole decision changes (you will exploit that in lab 3.4).

**The packet.** ARP rides directly in an Ethernet frame, EtherType `0x0806`
(not inside IP). The fixed header is `struct arphdr` (`<linux/if_arp.h>`):

| Field | Bytes | Ethernet/IPv4 value |
|---|---|---|
| `ar_hrd` hardware type | 2 | `1` (ARPHRD_ETHER) |
| `ar_pro` protocol type | 2 | `0x0800` (IPv4) |
| `ar_hln` hw addr len | 1 | `6` |
| `ar_pln` proto addr len | 1 | `4` |
| `ar_op` opcode | 2 | `1` request, `2` reply |

Then four variable-length fields, whose sizes come from `ar_hln`/`ar_pln`.
For Ethernet+IPv4 that layout is `struct ether_arp` (`<netinet/if_ether.h>`):
sender MAC (6), sender IP (4), target MAC (6), target IP (4). Total payload 28
bytes; the whole frame is 14 + 28 = 42, padded to the 60-byte Ethernet minimum.

**Request vs reply.**

- Request: "who has `target IP`? tell `sender IP`." Sent to the broadcast MAC
  `ff:ff:ff:ff:ff:ff` so every host on the segment sees it. Target MAC is zero.
- Reply: "`target IP` is at `this MAC`." Sent *unicast* straight back to the
  requester, whose MAC the responder just learned from the request.

A host that sees a request also learns the sender's mapping for free — passive
learning, which matters for both performance and spoofing.

**The neighbour table** is the generic layer-3→layer-2 cache; ARP (IPv4) and
NDP (IPv6) are two front ends to it. Each entry (`struct neighbour`,
`<net/neighbour.h>`) has a state:

| State | Meaning |
|---|---|
| `INCOMPLETE` | request sent, no reply yet; packets queued |
| `REACHABLE` | confirmed recently; use it, no questions asked |
| `STALE` | was valid, confirmation has aged out; still used, will verify on next use |
| `DELAY` | used while STALE; waiting a moment before probing, in case upper layers confirm |
| `PROBE` | actively unicast-probing to confirm |
| `FAILED` | probing got no answer; packets dropped |
| `PERMANENT` | set by hand; never expires, never probed |
| `NOARP` | valid, but this device/entry does not use ARP at all |

Lifecycle of a normal entry: a packet needs it → `INCOMPLETE` while the request
is out → `REACHABLE` on reply. After `base_reachable_time` without
confirmation it drops to `STALE`. Next use moves it `STALE`→`DELAY`→`PROBE`;
a reply returns it to `REACHABLE`, silence sends it to `FAILED`. "Confirmation"
can come cheaply from an upper layer (a TCP ACK arriving proves the neighbour is
there), which is why a busy flow keeps an entry `REACHABLE` without extra ARP.

Key timers live under `/proc/sys/net/ipv4/neigh/<iface>/`:
`base_reachable_time_ms`, `gc_stale_time`, `delay_first_probe_time`,
`mcast_solicit`/`ucast_solicit` (probe counts).

**Packets queued while resolving.** While an entry is `INCOMPLETE` the kernel
holds a short queue of pending packets (`unres_qlen`). On reply they are sent;
on failure they are dropped. This is why the very first ping to a fresh
neighbour sometimes shows one extra millisecond or a single early drop.

**IPv6 NDP is the same machinery.** Neighbour Discovery (RFC 4861) replaces ARP
with ICMPv6 messages but uses the exact same neighbour-table code in the
kernel. A Neighbour Solicitation is sent not to broadcast but to the
destination's *solicited-node multicast* address
(`ff02::1:ffXX:XXXX`, built from the low 24 bits of the target), which switches
with MLD snooping can confine. `ip -6 neigh` shows the same states.

## In the kernel and in C

- `net/ipv4/arp.c`: `arp_rcv` is the packet handler registered for
  `ETH_P_ARP`; `arp_process` validates and either answers a request or feeds a
  reply into the neighbour table; `arp_solicit` builds and sends requests.
- `net/core/neighbour.c` is protocol-independent: `neigh_lookup`,
  `neigh_resolve_output` (the output path that triggers resolution and queues
  packets), the state machine and the garbage-collection timers.
- Userspace has two ways to touch the table. The old ioctl interface —
  `SIOCGARP`/`SIOCSARP`/`SIOCDARP` with `struct arpreq` — is what you will find
  in a lot of legacy and embedded code; it is IPv4-only and limited. The modern
  interface is rtnetlink: `RTM_NEWNEIGH`/`RTM_DELNEIGH`/`RTM_GETNEIGH`, which is
  what `ip neigh` uses and what covers IPv6. In a disassembler, an `ioctl` with
  request `0x8954`..`0x8955` is the ARP ioctls; a `socket(AF_NETLINK, …,
  NETLINK_ROUTE)` followed by `struct nlmsghdr` with type 28/29 is the neigh
  rtnetlink path.
- `ip neigh` cheat sheet:
  `ip neigh show` / `ip -s neigh` (with stats) / `ip -j neigh` (JSON);
  `ip neigh flush dev eth0`; `ip neigh add 10.0.0.9 lladdr 02:.. dev eth0`
  (add `nud permanent` for a static entry); `ip monitor neigh` to watch
  transitions live.

## Lab

```
   h1 eth0 10.3.1.1/24 ================ eth0 10.3.1.2/24 h2
        (IPv6 link-local too)   veth
```

`netlab up 3.1` brings this up but turns **ARP off** on `eth0` at both ends
(the `NOARP` interface flag, as `ip link set dev eth0 arp off` sets). IPv6 is
enabled so you can watch NDP.

1. With ARP still off, try `netlab sh h1 ping -c1 10.3.1.2`. It fails — look at
   `ip neigh` on h1 and note the entry never leaves `INCOMPLETE`/`FAILED`
   because the kernel will not emit ARP on a `NOARP` device.
2. Observe NDP instead (NDP does not use the ARP flag). Find h2's link-local
   address (`ip -6 addr show dev eth0`, the `fe80::` one) and
   `ping -6 -c1 <that>%eth0` from h1. In another shell run
   `ip monitor neigh` on h1 and watch the IPv6 entry go
   `INCOMPLETE`→`REACHABLE`→ later `STALE`.
3. Watch a v4 entry age. Temporarily `ip link set dev eth0 arp on` on both,
   ping once, then run `ip -s neigh show dev eth0` every few seconds and watch
   `REACHABLE`→`STALE`. Then turn ARP back **off** on both before checking.
4. See `FAILED`: `ip neigh get 10.3.1.200 dev eth0` for an address nobody owns.
5. **Checked task.** With ARP left off on both sides, make h1 and h2 ping each
   other by installing static (`PERMANENT`) neighbour entries by hand on each,
   mapping the other's IP to the other's MAC. Find the MACs with
   `ip -j link show dev eth0`.

Then run `netlab check`.

## Review questions

<details><summary>Why does a wrong subnet mask break connectivity even when routing "looks" fine?</summary>

The mask decides the on-link test. If the kernel thinks the destination is
on-link when it is not, it ARPs for the destination's own IP and gets no
answer (nobody on this segment owns it). If it thinks an on-link host is
off-link, it sends the frame to the gateway's MAC instead. Either way the
layer-2 address is wrong and packets go nowhere.
</details>

<details><summary>A device has ARP off (NOARP). Can you still communicate over it?</summary>

Yes, if the neighbour entries are supplied another way — static `PERMANENT`
entries (this lab), or because the medium does not need resolution at all
(point-to-point links, some tunnels, which come up NOARP by nature). The kernel
just never emits or expects ARP on that device.
</details>

<details><summary>Why is an ARP reply unicast but a request broadcast?</summary>

The requester does not yet know the target's MAC, so it must flood the request
to everyone. The responder, however, learned the requester's MAC straight from
that request, so it can answer directly without bothering the rest of the
segment.
</details>

<details><summary>A long-lived TCP connection keeps working for an hour with no visible ARP traffic. How does the neighbour entry stay REACHABLE?</summary>

Upper-layer confirmation. Each ACK that arrives on the socket tells the
neighbour layer the path is still good (`neigh->confirmed` is updated), so the
entry is refreshed without any ARP probe. ARP only reappears if the flow goes
idle long enough for the entry to go STALE and then be used again.
</details>

<details><summary>In firmware you see ioctl(fd, 0x8955, &buf). What is it doing?</summary>

`0x8955` is `SIOCSARP`: setting a static ARP entry via `struct arpreq`. Seeing
it tells you the code pins a particular IP→MAC mapping, often for a fixed peer
or gateway — worth noting both for behaviour and as a spoofing-resistance
measure.
</details>

## Going deeper

- RFC 826 (ARP), RFC 5227 (IPv4 address conflict / ACD), RFC 4861 (NDP)
- `man 8 ip-neighbour`, `man 7 arp`
- `net/ipv4/arp.c`, `net/core/neighbour.c`, `include/net/neighbour.h`
