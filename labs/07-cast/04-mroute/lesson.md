# 7.4 Multicast routing

## Why this matters

In lab 7.2 the group never left its link. Carrying it across a router is
a different problem from unicast routing, and the routing table you
filled in module 5 plays no part in it: a group address is not a place,
so "the next hop towards 239.1.2.3" does not exist. A router forwards
multicast by a separate table, keyed by *source and group*, that says
which interface a flow must arrive on and which interfaces get a copy.

In Linux that table lives in the kernel but is empty until a user-space
daemon fills it, and the kernel *asks* the daemon when a packet arrives
that it has no entry for. Every multicast routing program uses this one
interface: `pimd`, FRR, `smcroute`, and the `igmpproxy` in most home
routers that carry IPTV. In router firmware you will find it as a small
daemon holding a raw IGMP socket and calling `setsockopt()` with option
numbers from 200 upwards. This lab has you write the smallest such
daemon.

## Concepts

**Forwarding away from the source.** Unicast forwarding looks at the
destination and picks one way out. A multicast destination names a set of
receivers in unknown places, so the router has to know, per flow, on
which interfaces receivers (or routers leading to receivers) are, and
copy the packet to each. The flows form a tree with the source at the
root.

**(S,G).** A forwarding entry is identified by source address S and group
G, and holds:

- the **incoming interface**: the one interface on which packets from S
  are accepted, and
- the **outgoing interface list**.

A packet from S to G that arrives on any other interface is dropped. This
is the *reverse path forwarding* check, and it is what keeps multicast
from looping. A unicast packet caught in a loop circles until its TTL
runs out. A multicast packet in a loop is *copied* on every round, to
every outgoing interface, so loops multiply traffic. Routing protocols
choose the incoming interface as the one their unicast route to S points
out of: the interface the router would use to reach the source is the
only one on which it believes packets from that source.

**TTL thresholds.** Each outgoing interface of an entry has a threshold,
and a packet is sent out only if its TTL is greater. A forwarded packet
has its TTL decremented, as in unicast. With a threshold of 1, a packet
arriving with TTL 1 stays where it is, which is why the default TTL of 1
(lab 7.2) confines a sender to its link. Higher thresholds on the
interfaces at a site's edge were the original way to scope multicast:
"TTL below 16 stays inside the site".

**Who fills the table.** Two questions have to be answered for every
group: where are receivers, and where is the source.

- On the last hop, receivers tell the router with IGMP (lab 7.2). The
  router is the querier of lab 7.3.
- Between routers, a multicast routing protocol passes that knowledge
  towards the source. Today that is **PIM** (Protocol Independent
  Multicast: independent of which unicast routing protocol filled the
  table it uses for the reverse path check). In sparse mode a router that
  has members sends a PIM join hop by hop towards the source (or towards
  an agreed meeting point, the rendezvous point), and each router on the
  way adds the interface the join arrived on to its outgoing list.
- Small networks skip the protocol: static entries (`smcroute`), or a
  proxy that forwards between one "upstream" interface and the LANs whose
  IGMP reports it hears (`igmpproxy`).

**Control plane and data plane.** As with unicast routing daemons, the
kernel forwards and a daemon decides. What is different is the direction
of the first step. The daemon does not install entries in advance,
because it cannot know which sources will start sending. Instead:

1. A packet for (S,G) arrives and no entry matches.
2. The kernel keeps the packet in a short queue and sends the daemon a
   message: "no entry for S, G, arrived on interface i".
3. The daemon decides and installs an entry (or does nothing).
4. The kernel forwards the queued packet by the new entry, and all later
   ones without asking.

If no answer comes, the queued packets are discarded after a few seconds
and the next packet asks again.

**Virtual interfaces.** The kernel's multicast table does not refer to
network devices directly but to **vifs**, small integers the daemon
assigns when it registers the interfaces it wants to route between (at
most 32). The indirection comes from the 1990s, when most "interfaces"
of a multicast router were tunnels through routers that could not
forward multicast. It also means that an interface the daemon did not
register does not take part at all.

**What never gets forwarded.** Groups in 224.0.0.0/24, and packets whose
TTL does not exceed the threshold. Unicast forwarding (`ip_forward`) is a
separate switch and is not consulted.

## In the kernel and in C

The interface is a set of socket options at level `IPPROTO_IP` on one
special socket, defined in `<linux/mroute.h>` and implemented in
`net/ipv4/ipmr.c` (`ip_mroute_setsockopt()`).

| Option | Value | Argument |
|---|---|---|
| `MRT_INIT` | 200 | `int` |
| `MRT_DONE` | 201 | none needed |
| `MRT_ADD_VIF` / `MRT_DEL_VIF` | 202 / 203 | `struct vifctl` |
| `MRT_ADD_MFC` / `MRT_DEL_MFC` | 204 / 205 | `struct mfcctl` |

```c
struct vifctl {
    vifi_t        vifc_vifi;        /* vif number, unsigned short */
    unsigned char vifc_flags;       /* VIFF_USE_IFINDEX = 0x8, VIFF_TUNNEL, VIFF_REGISTER */
    unsigned char vifc_threshold;
    unsigned int  vifc_rate_limit;
    union {
        struct in_addr vifc_lcl_addr;
        int            vifc_lcl_ifindex;
    };
    struct in_addr vifc_rmt_addr;   /* tunnels only */
};

struct mfcctl {                     /* 60 bytes */
    struct in_addr mfcc_origin;     /* S */
    struct in_addr mfcc_mcastgrp;   /* G */
    vifi_t         mfcc_parent;     /* incoming vif */
    unsigned char  mfcc_ttls[MAXVIFS];   /* per vif: 0 = not out of here, else threshold */
    unsigned int   mfcc_pkt_cnt, mfcc_byte_cnt, mfcc_wrong_if;
    int            mfcc_expire;
};
```

- `MRT_INIT` is accepted only on `socket(AF_INET, SOCK_RAW, IPPROTO_IGMP)`
  and needs `CAP_NET_ADMIN`. The socket becomes the namespace's
  `mroute_sk`; there can be one, and a second `MRT_INIT` fails with
  `EADDRINUSE`. It raises `net.ipv4.conf.all.mc_forwarding` to 1, a
  sysctl that is read-only for everyone else.
- `MRT_ADD_VIF` → `vif_add()`: fills a `struct vif_device`, puts the
  network device into all-multicast mode, and sets that interface's own
  `mc_forwarding`.
- With `mc_forwarding` set on the receiving interface, the input route
  for a multicast packet (other than 224.0.0.0/24) gets `ip_mr_input()`
  as its handler. It looks the flow up with `ipmr_cache_find()`.
- No entry: `ipmr_cache_unresolved()` queues the packet on a new
  unresolved entry and `ipmr_cache_report()` builds the message for the
  daemon. It is delivered on the routing socket as if it were a received
  packet: a copy of the packet's IP header, read as

  ```c
  struct igmpmsg {
      __u32 unused1, unused2;
      unsigned char im_msgtype;     /* IGMPMSG_NOCACHE = 1, IGMPMSG_WRONGVIF = 2 */
      unsigned char im_mbz;         /* where iphdr.protocol is: always 0 */
      unsigned char im_vif;
      unsigned char im_vif_hi;
      struct in_addr im_src, im_dst;
  };
  ```

  followed by 8 more bytes: 28 in all. The zero in the protocol position
  is how a daemon tells these messages from the real IGMP packets the same
  socket receives, since no real packet has protocol 0.
- `MRT_ADD_MFC` → `ipmr_mfc_add()`: creates the `struct mfc_cache` entry,
  and if an unresolved entry for the same (S,G) exists, forwards its
  queued packets at once (`ipmr_cache_resolve()`).
- `ip_mr_forward()` does the work per packet: compare the arriving vif
  with the entry's parent (a mismatch is counted in the entry's
  `wrong_if`), then for each vif whose threshold is non-zero and below
  the packet's TTL, `ipmr_queue_xmit()`, which decrements the TTL and
  sends a copy.
- `MRT_DONE`, closing the socket, or the death of the process all end in
  `mroute_clean_tables()`: vifs and entries are removed and
  `mc_forwarding` drops back to 0. A crashed routing daemon therefore
  stops all multicast forwarding at once, unlike a crashed unicast daemon,
  whose routes usually stay.
- State for humans: `/proc/net/ip_mr_vif`, `/proc/net/ip_mr_cache` and
  `ip mroute show`. The cache file prints addresses as the 32-bit word in
  memory, in hex: on a little-endian machine 239.7.7.7 reads `070707EF`.
  Its `Oifs` column is `vif:threshold` pairs.
- IPv6 has the same interface on a raw ICMPv6 socket: `MRT6_INIT`,
  `struct mif6ctl`, `struct mf6cctl`, in `net/ipv6/ip6mr.c`.
- In a disassembler: `socket(2, 3, 2)` followed by
  `setsockopt(fd, 0, 200, …)` is a multicast router starting, and the
  values 202 and 204 mark the functions that add interfaces and routes.
  A receive loop that tests the byte at offset 9 of the buffer for zero
  is the upcall handler. Read what it does with `im_src`: a daemon that
  installs an entry for any source that shows up, as this lab's does, lets
  every host on the incoming LAN inject traffic into the group.

## Lab

```
 s1 .11 --+
          +-- sw1 ---- eth0  r1  eth1 ---------- rcv   .2
 s2 .12 --+             .1       .1    10.7.40.0/24
      10.7.4.0/24                eth2 ---------- other .2
                                 .1    10.7.41.0/24
```

r1 is an ordinary router: `ip_forward` is 1 and unicast works between
all hosts. `netlab status` prints the group, the port, and the commands
for sending and receiving.

1. Start the receiver on rcv and send five datagrams from s1 with TTL 8.
   Nothing arrives. Capture on r1's eth0: does r1 get them? Look at
   `sysctl net.ipv4.conf.all.mc_forwarding` on r1 and try to set it.
2. Read `/usr/include/linux/mroute.h`: the `MRT_` options, `struct
   vifctl`, `struct mfcctl`, `struct igmpmsg`.
3. **Implement `mrt_open()` and `add_vif()`** in `minimroute.c`. Run

   ```
   netlab sh r1 ./bin/minimroute eth0 eth1 GROUP
   ```

   and, from another terminal, read `/proc/net/ip_mr_vif` and the sysctl
   again. Start a second copy: what is the error?
4. Before writing the rest, make `handle_message()` print the length and
   the bytes of what it reads, and send one datagram from s1. Match the
   bytes against `struct igmpmsg` and against the IP header of the packet
   you sent. Look at `/proc/net/ip_mr_cache` and `ip mroute show` on r1
   straight after sending, and again some seconds later.
5. **Implement `add_route()` and `handle_message()`.** Send three
   datagrams with TTL 8 while capturing on rcv. Does the first one
   arrive, although no entry existed when it reached r1? With which TTL?
6. Read `ip mroute show` and `/proc/net/ip_mr_cache`. Decode the Group and
   Origin columns by hand, send more, and watch the counters.
7. Send from s2. How many entries are there now, and why is one entry for
   the group not enough for the kernel?
8. Send from s1 with TTL 1, then with TTL 2. Explain both results with the
   threshold you set.
9. Send to the group from rcv. Which vif does the kernel's message name?
   Your program must not install an entry. Send to a different group from
   s1: same.
10. Stop the receiver on rcv, capture there, and send from s1. r1 still
    forwards. What would a real multicast router need to know to stop,
    and where would it learn it?
11. Stop `minimroute` with Ctrl-C and look at the proc files and the
    sysctl. Then start it again and kill it with `kill -9`: same result?

Then run `netlab check`.

## Review questions

<details><summary>Why must a multicast router check the interface a packet arrived on, when a unicast router does not?</summary>

Because it copies. A unicast packet in a routing loop is one packet that
dies when its TTL reaches zero. A multicast packet is duplicated to every
outgoing interface at every router, so a loop, or simply two paths from
the source to the same router, multiplies it: every round produces more
copies. Accepting a flow on exactly one interface, the one on the
router's own shortest path back to the source, makes the set of
forwarding paths a tree, and a tree has no loops and delivers one copy.
</details>

<details><summary>The first packet of a flow arrives before any entry exists. Why is it not lost, and when is it lost after all?</summary>

The kernel puts it on a queue attached to an "unresolved" entry for that
(S,G) and asks the daemon. When the daemon installs the entry, the queued
packets are forwarded by it. They are lost if the daemon does not answer
(it decides not to forward, or is too slow): the unresolved entry and its
queue are discarded after some seconds. The queue is short, so a burst
that arrives faster than the daemon answers also loses packets.
</details>

<details><summary>A sender uses TTL 1 and the receivers are behind one multicast router whose configuration is correct. What do you see on the router, and what is the fix?</summary>

The packets arrive at the router and are not forwarded. The entry for
the flow exists and its packet counter rises with every datagram: the
lookup succeeds, but no outgoing interface has a threshold below the
packet's TTL. Nothing appears on the outgoing side.
The fix is at the sender: `IP_MULTICAST_TTL`, set to at least the number
of routers to cross plus one.
</details>

<details><summary>What happens to multicast forwarding when the routing daemon crashes, and why is that different from a unicast routing daemon?</summary>

It stops immediately. The forwarding table is tied to the daemon's
socket: when the socket is closed, by the program or by the kernel
cleaning up after it, all vifs and entries are deleted and `mc_forwarding`
is switched off. Unicast routes installed by a daemon are ordinary
entries in the routing table that stay until someone removes them. The
multicast design reflects the upcall: without a daemon to ask, the kernel
could never add an entry for a new source, so it does not pretend.
</details>

<details><summary>Your minimroute forwards the group whether or not anyone on eth1 wants it, and for any source on eth0. Name what a real router does about each.</summary>

Receivers: it acts as IGMP querier on eth1 and adds eth1 to an entry's
outgoing list only while a report for the group has been heard there
recently; with no members, and no downstream router that asked by PIM,
the entry has an empty outgoing list and the flow is dropped on arrival.
Sources: policy. It may restrict which sources may send to which groups
(access lists, or source-specific multicast, where receivers name the
source they want and others are never forwarded).
</details>

## Going deeper

- `man 4 multicast` does not exist on Linux; the documentation is
  `include/uapi/linux/mroute.h`, `net/ipv4/ipmr.c`, and the source of a
  small daemon: `smcroute` (static entries) or `igmpproxy` are a few
  hundred lines each around the calls you just wrote
- `man 8 ip-mroute`; `ip -s mroute show` for counters
- RFC 7761 (PIM sparse mode), RFC 4607 (source-specific multicast),
  RFC 4605 (IGMP proxying)
- `MRT_TABLE` and `ip mrule`: several multicast routing tables in one
  namespace, each with its own daemon socket
- `MRT_ADD_MFC_PROXY` and (*,G) entries: forwarding a group regardless of
  source, as proxies do
- `IGMPMSG_WRONGVIF` and `MRT_ASSERT`: how the kernel tells a PIM daemon
  that a flow is arriving on the wrong interface
