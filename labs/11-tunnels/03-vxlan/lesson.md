# 11.3 VXLAN: many Ethernet segments over one IP network

## Why this matters

GRETAP (lab 11.2) stretches one LAN between two points. A data centre,
a cloud, or a cluster of container hosts needs something else:
thousands of separate layer-2 segments, each spread over any number of
hosts, on top of an IP network that knows nothing about them. 802.1Q
VLANs (lab 1.4) do not reach that far: 4094 of them, and every switch
on the path must be configured for each.

VXLAN is the answer the industry settled on. Every "virtual network" a
cloud provider gives a tenant, Kubernetes pod networks with Flannel or
Calico in VXLAN mode, Docker's overlay networks, and the EVPN fabrics
that replaced spanning tree in data centres are VXLAN segments or a
close relative. If you capture on a server in such an environment, most
of what you see is UDP port 4789 with someone else's Ethernet frames
inside.

The mechanism is small: eight bytes of header and a forwarding table
with one extra column. This lab builds a three-site segment by hand;
lab 11.4 implements the data path in C.

## Concepts

**The encapsulation.**

```
 | outer IPv4 | UDP (dst 4789) | VXLAN | inner Ethernet | inner IPv4 | payload
     20 bytes       8 bytes      8 bytes     14 bytes
```

```
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |R|R|R|R|I|R|R|R|            Reserved                           |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                VXLAN Network Identifier (VNI) |   Reserved    |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The I flag (first byte 0x08) says the VNI is valid. The **VNI** is 24
bits: about 16 million segments. It plays the role of a VLAN ID: frames
with different VNIs belong to different LANs and never mix. Fifty
bytes of overhead in total over IPv4.

**Why UDP.** GRE would have done the job. UDP was chosen for what the
underlay does with it. Routers and NICs that spread traffic over
several paths or CPU cores do so by hashing addresses and ports. All
GRE packets between two endpoints look alike to them; VXLAN packets do
not, because the sender derives the outer **source port** from a hash
of the inner frame's addresses and ports. Each inner flow keeps its
own source port, so it stays in order, and different flows take
different paths. The destination port is always 4789. (Linux used
8472 before the port was assigned and still does if you do not say
`dstport 4789`; `ip` warns about it.)

**VTEP.** The device that wraps and unwraps is a *VXLAN tunnel
endpoint*. It has an address in the underlay, and on the overlay side
it is a port of a bridge, as gt1 was. Unlike a GRE tunnel it is not
point-to-point: one vxlan interface talks to any number of other
VTEPs.

**The forwarding table with one more column.** A bridge's FDB says
"MAC address X is behind port P". For port vx0 that is not enough;
the VTEP also needs to know *which remote VTEP*. So there are two
tables, and `bridge fdb show` prints both:

```
 02:00:00:00:05:00 dev vx0 master br0          <- the bridge: behind port vx0
 02:00:00:00:05:00 dev vx0 dst 203.0.113.1 self   <- the vxlan device: at this VTEP
```

Entries arrive there in three ways:

1. *Learning.* When a frame comes out of the tunnel, the vxlan device
   notes the inner source MAC and the outer source IP. This is on by
   default and is the same idea as a switch learning ports.
2. *Static entries*, added by an administrator or a control plane.
3. Not at all, in which case the frame is flooded.

**Flooding: BUM traffic.** Broadcast, unknown unicast and multicast
frames have to reach every VTEP of the segment. The VTEP must be told
who they are:

- *A multicast group* in the underlay (`group 239.1.1.1`): every VTEP
  joins it, and flooded frames are sent to the group. This is the
  original design. It needs multicast routing in the underlay (lab
  7.4), which many networks do not offer.
- *A flood list* (head-end replication): the VTEP sends one unicast
  copy to each other VTEP. On Linux the list is the set of FDB entries
  with the all-zero MAC address:

  ```
  bridge fdb append 00:00:00:00:00:00 dev vx0 dst 203.0.113.1
  bridge fdb append 00:00:00:00:00:00 dev vx0 dst 192.0.2.1
  ```

  `append`, not `add`: several entries with the same MAC.
- For exactly two endpoints, `remote ADDR` on the device does the same
  as a single flood entry.

A VTEP without any of these can receive but cannot start a
conversation: its hosts' ARP requests go nowhere.

**Flood-and-learn versus a control plane.** What you build here is
"flood and learn": the data plane discovers where MAC addresses are by
flooding. Large deployments turn learning off (`nolearning`) and let a
control plane install the entries: BGP EVPN (the routing daemon FRR
writes FDB and neighbour entries), or an orchestrator that knows where
each container is and programs the entries itself. The VTEP can then
also answer ARP requests locally (`proxy`), and broadcasts all but
disappear from the underlay. The packet format is the same.

**MTU.** Fifty bytes. If the vxlan device is created with `dev IFACE`
it takes that interface's MTU minus 50 (1450 over Ethernet); without,
it starts at 1500, and the outer packets are then up to 1550 bytes.
As with GRETAP, the right fix is an underlay MTU with room to spare.
Linux's vxlan driver softens the layer-2 MTU problem of lab 11.2: when
a bridged frame carrying a DF-marked IP packet is too large for the
tunnel, it answers the sending host itself with a "fragmentation
needed" that appears to come from the packet's destination.

**Security.** None, again. A VXLAN packet is a UDP datagram anyone can
send. A VTEP reachable from an untrusted network accepts frames for
any VNI it has from any source address. Segments keep tenants apart
only as long as the underlay is closed to them.

## In the kernel and in C

- `ip link add vx0 type vxlan id VNI local ADDR dstport 4789` is an
  `RTM_NEWLINK` with kind "vxlan" and attributes `IFLA_VXLAN_ID`,
  `IFLA_VXLAN_LOCAL`, `IFLA_VXLAN_PORT`, and optionally
  `IFLA_VXLAN_GROUP` (remote or multicast group), `IFLA_VXLAN_LINK`
  (`dev`), `IFLA_VXLAN_LEARNING`, `IFLA_VXLAN_AGEING`,
  `IFLA_VXLAN_PORT_RANGE` (`srcport MIN MAX`), `IFLA_VXLAN_TTL`
  (`<linux/if_link.h>`).
- The driver is `drivers/net/vxlan/vxlan_core.c`. Bringing the device
  up opens a kernel UDP socket on the port (`vxlan_sock_add()`; you
  can see it with `ss -uln` as 0.0.0.0:4789) and registers
  `vxlan_rcv()` as its `encap_rcv` callback, so datagrams for that
  port never reach a user-space socket.
- The header:

  ```c
  struct vxlanhdr {               /* <net/vxlan.h> */
      __be32 vx_flags;            /* VXLAN_HF_VNI = 0x08000000 */
      __be32 vx_vni;              /* VNI in the upper 24 bits */
  };
  ```

  On receive, `vxlan_rcv()` checks that the I flag is set, finds the
  device for the VNI (`vxlan_vs_find_vni()`), and drops the packet if
  flag or reserved bits are set that the device was not configured
  for. Then `vxlan_snoop()` learns (inner source MAC, outer source IP),
  and the inner frame is received on the vxlan device.
- On transmit, `vxlan_xmit()` looks the destination MAC up in the
  device's FDB. A hit gives the remote VTEP. A
  miss falls back to the all-zero entry, and the frame is sent once per
  remote listed there. `vxlan_xmit_one()` builds the headers; the
  source port comes from `udp_flow_src_port()`, a hash of the inner
  flow mapped into the local port range.
- FDB entries of the vxlan device are neighbour-table messages:
  `RTM_NEWNEIGH` with family `AF_BRIDGE`, flag `NTF_SELF`, the MAC in
  `NDA_LLADDR`, and the remote VTEP in `NDA_DST` (optionally
  `NDA_PORT`, `NDA_VNI`, `NDA_IFINDEX` for a per-entry port, VNI or
  underlay interface). `NTF_MASTER` addresses the bridge's table
  instead. This is the interface control planes program.
- `external` (collect-metadata) mode creates one vxlan device for all
  VNIs: VNI and remote address are then attached to each packet by
  whoever sends it (a `tc` action, an eBPF program, Open vSwitch).
  Container network plugins use this.
- In a disassembler or a firmware image: UDP port 4789 (0x12B5) or
  8472 (0x2118), a first payload byte of 0x08, and a 24-bit value at
  payload offset 4. Hardware VTEPs (switch ASICs, "smart" NICs) do the
  same in silicon, which is why the format is so rigid.

## Lab

```
 h1 10.11.30.11 -- lan1 [br0] v1 wan 198.51.100.1 -- eth0 +------+
 h2 10.11.30.12 -- lan1 [br0] v2 wan 203.0.113.1  -- eth1 | core |
 h3 10.11.30.13 -- lan1 [br0] v3 wan 192.0.2.1    -- eth2 +------+
```

Three sites, one subnet. core routes between the three VTEP networks
and does not forward multicast. `netlab status` shows the VNI for this
run.

1. On each VTEP create `vx0`: `type vxlan id VNI local <its wan
   address> dstport 4789`, with br0 as master, and bring it up. Leave
   out `dstport` once to read the warning, and look at
   `ip -d link show vx0`: `ttl`, `ageing`, `srcport`, `udpcsum`.
2. Ping h2 from h1. It fails. Capture on v1's wan: does anything
   leave? Look at `bridge fdb show dev vx0`. What is the device
   missing?
3. Give v1 flood entries for v2 and v3 (the all-zero MAC, `bridge fdb
   append`), and nothing yet on v2 and v3. Ping h2 from h1, then h1
   from h2. Explain why one direction can start a conversation and the
   other cannot, and why the second works once the first has run.
4. Complete the flood lists on v2 and v3. On v1, find h2's MAC address
   in `bridge fdb show br br0` twice, and say what each line means.
5. Capture one echo request on core (`tcpdump -lni eth0 -xx udp port
   4789`) and decode it: the VXLAN flags byte, the VNI (compare with
   `netlab status`), the inner MAC addresses. Count the bytes in front
   of the inner IP header.
6. Watch the outer UDP source port while you ping h2 and then h3 from
   h1, and for a UDP or TCP flow (`python3 lib/netlab/probe.py udp
   10.11.30.12 9 x` a few times from h1). What stays the same within a
   flow, and what changes between flows?
7. Ping an unused address (10.11.30.99) from h1 with captures on h2
   and h3: the ARP request reaches both. Then ping h2 and capture on
   core's eth2, the link to v3: once v1 has learned h2, what is still
   sent towards v3?
8. `ping -M do -s 1472 10.11.30.12` from h1. Read the error carefully:
   which address does it claim to come from, and which MTU does it
   name? Which device really sent it? Compare with lab 11.2.

Then run `netlab check`.

## Review questions

<details><summary>`bridge fdb show br br0` on v1 lists h2's MAC address twice, once with `master br0` and once with `dst 203.0.113.1 self`. Why two entries?</summary>

They are entries of two different tables that happen to be printed by
one command. The first belongs to the bridge and answers "out of which
port?": vx0. The second belongs to the vxlan device and answers "to
which remote VTEP?": 203.0.113.1. A frame for h2 is first switched to
port vx0 by the bridge, and then the vxlan device looks the same MAC
up again to choose the outer destination address.
</details>

<details><summary>v1 has no flood entry for v3, but v3 has one for v1. h3 pings h1 successfully; h1 cannot ping h3 from a cold start. Explain both.</summary>

h3's ARP request is a broadcast; v3 floods it to v1. On arrival v1
learns h3's MAC address behind 192.0.2.1 from the packet itself, so
h1's unicast ARP reply and everything after it has an FDB entry and
needs no flooding. In the other direction h1's ARP request is flooded
only to the VTEPs on v1's list, which does not include v3; it never
arrives, and there is nothing to learn from. After h3 has spoken once,
both hosts have neighbour entries and v1 has the FDB entry, so h1 can
ping h3 until those age out (300 seconds for the FDB entry).
</details>

<details><summary>Why does the sender vary the outer UDP source port, and why per flow rather than per packet?</summary>

Underlay routers with several equal-cost paths, and NICs with several
receive queues, pick a path or queue by hashing the outer addresses
and ports. With a constant source port all traffic between two VTEPs
would use one path and one CPU. Deriving the port from a hash of the
inner headers spreads the load. It must be the same for all packets of
one inner flow, because packets taking different paths can overtake
each other, and TCP performs badly when segments arrive out of order.
</details>

<details><summary>What does the core router need routes for, and what does it learn about the overlay?</summary>

Routes for the VTEP addresses only. It forwards UDP datagrams between
them and needs no state per segment or per host; adding a thousand
segments changes nothing in the underlay. It can read everything,
though: nothing is encrypted, and the inner frames with their MAC and
IP addresses are plainly visible to it and to anyone capturing there.
</details>

<details><summary>An attacker can send UDP datagrams to a VTEP's port 4789 from outside. What can they do, and what do they need to know?</summary>

Inject arbitrary Ethernet frames into any segment whose VNI the VTEP
serves: spoofed ARP replies, frames with forged source MACs (which the
VTEP then *learns* behind the attacker's address, redirecting traffic
for that MAC to the attacker), packets addressed to hosts that are not
reachable from outside otherwise. They need the VNI, which is 24 bits
and often small or guessable, and nothing else: there is no
authentication. VTEPs therefore belong on an underlay that outsiders
cannot send to, with a filter on port 4789 at its edge.
</details>

<details><summary>When would you turn learning off?</summary>

When something else knows where every MAC address is: an EVPN control
plane or an orchestrator that created the endpoints in the first place.
Static entries are then authoritative, a forged frame cannot move a
MAC address, and unknown destinations can be dropped instead of
flooded. With ARP answered locally by the VTEP as well, the segment no
longer depends on broadcast at all.
</details>

## Going deeper

- RFC 7348 (VXLAN), RFC 8365 and RFC 7432 (EVPN as its control plane)
- `drivers/net/vxlan/vxlan_core.c`, `include/net/vxlan.h`,
  `Documentation/networking/vxlan.rst`
- `man 8 ip-link` (vxlan), `man 8 bridge` (fdb)
- FRR's EVPN documentation, for what a control plane writes into the
  tables you filled by hand
- The source of a container network plugin's VXLAN backend (Flannel's
  is short): it adds exactly three kinds of entries per remote host, a
  route, a neighbour entry and an FDB entry
- VXLAN-GPE and Geneve (lab 11.5) for what was added later
