# 11.5 Geneve and L2TPv3: the same idea with other headers

## Why this matters

By now the pattern is clear: outer IP header, something to identify
the tunnel, the original packet or frame. The number of protocols that
follow it is large, and you will meet most of them in captures without
warning. This lab adds the two that matter most after GRE and VXLAN,
so that the family is complete and a new member is recognised as one.

**Geneve** is VXLAN's successor: the same job, with a header that says
what it carries and has room for metadata. Open Virtual Network (OVN),
several Kubernetes network plugins and cloud load-balancer products
use it, on UDP port 6081.

**L2TPv3** comes from the other side of the industry: carriers. Its
ancestor, L2TPv2, is what hauls a DSL subscriber's PPP session from
the access network to the ISP, to this day. Version 3 generalised it
into a "pseudowire": any layer-2 circuit, Ethernet included, between
two routers. It appears in provider networks, in some enterprise
site-to-site setups, and in embedded gateways.

You configure Geneve here. L2TPv3 is described and its commands are
given, but the checks do not use it.

## Concepts

**Geneve** (RFC 8926).

```
 | outer IP | UDP (dst 6081) | Geneve (8 bytes + options) | inner Ethernet | ...

  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |Ver|  Opt Len  |O|C|    Rsvd.  |          Protocol Type        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |        Virtual Network Identifier (VNI)       |    Reserved   |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                    Variable-Length Options                    |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Compared with VXLAN's eight bytes:

- *Protocol Type*, an EtherType as in GRE. 0x6558 means an Ethernet
  frame follows; other values allow IP packets without an inner
  Ethernet header. VXLAN has no such field and always carries Ethernet.
- *Opt Len*, six bits, the length of the options in units of four
  bytes: up to 252 bytes. A receiver finds the payload at
  8 + 4 × Opt Len, whether or not it understands the options.
- *Options* are type-length-value records: a 16-bit class (who defined
  it), an 8-bit type, a 5-bit length. They carry whatever the control
  plane wants to attach to a packet: the logical ingress port, a
  security group, a trace flag.
- *C*, "critical options present": a receiver that does not understand
  an option whose type has its high bit set must drop the packet. *O*
  marks a control (OAM) packet that is not to be forwarded to a tenant.
- The version is 0, and the VNI is 24 bits as before.

The UDP source port carries flow entropy exactly as in VXLAN. Without
options, Geneve costs the same 50 bytes over IPv4.

Geneve exists because VXLAN could not be extended: its reserved bits
were claimed by incompatible vendor extensions (VXLAN-GPE, group
policy), while NVGRE and STT did the same job with yet other headers.
Geneve's answer is a fixed minimal header plus options, so that the
next requirement does not need a new protocol.

**A layer-2 tunnel used as a routed link.** A geneve interface is an
Ethernet-like device, like gretap and vxlan. In labs 11.2 and 11.3
such a device was a bridge port. It can also simply be given an IP
address. Then the two routers are neighbours on a two-station
"Ethernet": each resolves the other's tunnel address by ARP *through
the tunnel*, and the route to the remote LAN names the far tunnel
address as gateway:

```
 ra: 10.11.50.1/30 on gnv0;  route 10.11.52.0/24 via 10.11.50.2
 rb: 10.11.50.2/30 on gnv0;  route 10.11.51.0/24 via 10.11.50.1
```

This costs 14 bytes more per packet than a layer-3 tunnel and gains
nothing by itself; it is done when the tunnel type on offer is a
layer-2 one. Since the routers route into the tunnel, they also answer
too-large DF packets with ICMP, as in lab 11.1.

**L2TPv3** (RFC 3931). Two layers:

- A *tunnel* (control connection) between two endpoints, identified by
  a 32-bit connection ID on each side. In full L2TP it runs a small
  reliable control protocol that sets up and tears down sessions;
  Linux also supports "unmanaged" tunnels where both ends are
  configured statically and no control messages flow.
- *Sessions* inside it, each a pseudowire carrying one layer-2
  circuit, identified by a 32-bit session ID chosen by the receiver.

The data packets:

```
 over IP (protocol 115):  | outer IP | Session ID (32) | Cookie (0, 32 or 64) | payload frame
 over UDP (port 1701):    | outer IP | UDP | flags/ver (16) | reserved (16) | Session ID | Cookie | payload
```

The optional *cookie* is a random value both ends agree on. A receiver
drops data packets whose cookie does not match. It guards against
misdirected packets and blind injection; it is sent in the clear and
is not a key. There is no flow entropy field: over IP, all packets of a
session look alike to the underlay.

L2TPv2 (RFC 2661) is the older form: UDP port 1701 only, 16-bit tunnel
and session IDs, PPP frames as payload. A "LAC" at the access network
tunnels subscribers' PPP sessions to an "LNS" at the ISP. "L2TP/IPsec"
VPN clients are L2TPv2 inside IPsec transport mode (lab 12.3), with
PPP doing the authentication and address assignment.

**The family so far.**

| | carried in | identifies the tunnel by | payload | overhead over IPv4 |
|---|---|---|---|---|
| IPIP | IP protocol 4 | addresses only | IPv4 | 20 |
| GRE | IP protocol 47 | optional 32-bit key | anything with an EtherType | 24 to 36 |
| GRETAP | IP protocol 47 | optional 32-bit key | Ethernet | 38 and up |
| VXLAN | UDP 4789 | 24-bit VNI | Ethernet | 50 |
| Geneve | UDP 6081 | 24-bit VNI | by Protocol Type | 50 plus options |
| L2TPv3 | IP protocol 115 or UDP 1701 | 32-bit session ID, cookie | a layer-2 circuit | depends on cookie and encapsulation |

None of them encrypts or authenticates.

## In the kernel and in C

- `ip link add gnv0 type geneve id VNI remote ADDR` creates the
  device: `RTM_NEWLINK`, kind "geneve", attributes `IFLA_GENEVE_ID`,
  `IFLA_GENEVE_REMOTE`, `IFLA_GENEVE_PORT`, `IFLA_GENEVE_TTL`,
  `IFLA_GENEVE_UDP_CSUM`, `IFLA_GENEVE_COLLECT_METADATA`. The driver is
  `drivers/net/geneve.c`. A configured device is point-to-point: it has
  one remote and no forwarding table. In `external` mode one device
  serves all VNIs and remotes, and the per-packet tunnel parameters,
  options included, come from `tc`, eBPF or Open vSwitch.
- The header (`include/net/geneve.h`), with bitfields ordered for the
  host's endianness:

  ```c
  struct genevehdr {
      u8     opt_len:6;           /* little-endian layout shown */
      u8     ver:2;
      u8     rsvd1:6;
      u8     critical:1;
      u8     oam:1;
      __be16 proto_type;
      u8     vni[3];
      u8     rsvd2;
      u8     options[];
  };

  struct geneve_opt {
      __be16 opt_class;
      u8     type;                /* high bit: critical */
      u8     length:5;            /* in 4-byte units, not counting these 4 bytes */
      u8     r3:1, r2:1, r1:1;
      u8     opt_data[];
  };
  ```

- As for VXLAN, the device opens a kernel UDP socket (port 6081) and
  takes datagrams from it through an `encap_rcv` callback
  (`geneve_udp_encap_recv()`); transmit is `geneve_xmit()`.
- By default the outer UDP checksum is not computed over IPv4:
  `ip -d link show gnv0` says `noudpcsum`, and the checksum field in a
  capture is zero.
- L2TP lives in `net/l2tp/`: `l2tp_core.c` (tunnels, sessions, the
  data header), `l2tp_ip.c` (a socket family for protocol 115,
  `IPPROTO_L2TP`), `l2tp_eth.c` (the Ethernet pseudowire, which creates
  an `l2tpethN` interface per session), `l2tp_ppp.c` (PPP over L2TP,
  for daemons such as xl2tpd) and `l2tp_netlink.c` (the generic netlink
  family "l2tp" that `ip l2tp` speaks). An unmanaged Ethernet
  pseudowire is two commands per side:

  ```
  ip l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local A remote B
  ip l2tp add session name l2tp0 tunnel_id 1 session_id 10 peer_session_id 10
  ```

  after which l2tp0 is an Ethernet interface to address or to put into
  a bridge.
- In a capture or a binary: UDP port 6081 (0x17C1), a first payload
  byte whose top two bits are zero and whose low six bits give the
  option length, and 0x6558 at offset 2. For L2TP: IP protocol 115
  (0x73) with the session ID as the first four payload bytes, or UDP
  port 1701 (0x06A5). Port 1701 with PPP inside on a customer-premises
  device means L2TPv2 towards an ISP or a VPN concentrator.

## Lab

```
 h1 10.11.51.2 -- ra 198.51.100.1 -- core -- 203.0.113.1 rb -- h2 10.11.52.2
```

core knows nothing about 10.11.x.x. `netlab status` shows the VNI for
this run. Build a Geneve tunnel between ra and rb, addressed
10.11.50.1/30 and 10.11.50.2/30, that carries traffic between the two
LANs.

1. On ra: `ip link add gnv0 type geneve id VNI remote 203.0.113.1`,
   give it 10.11.50.1/30 and bring it up; the mirror image on rb. Read
   `ip -d link show gnv0`: link type, MTU, `dstport`, the checksum
   setting.
2. Ping 10.11.50.2 from ra. Then `ip neigh show dev gnv0`: whose MAC
   address is that, and how did ra learn it?
3. Add the routes for the LANs, each `via` the far tunnel address, and
   ping h2 from h1.
4. Capture one echo request on core (`tcpdump -lni eth0 -xx udp port
   6081`) and decode the Geneve header: version and option length,
   the O and C bits, the protocol type, the VNI. Put it next to the
   VXLAN header from lab 11.3: which bytes moved, and which fields are
   new? Look at the outer UDP checksum field too.
5. Watch the outer source port for pings from h1 to h2 and from ra to
   10.11.50.2. Same idea as in lab 11.3?
6. `ping -M do -s 1422 10.11.52.2` from h1, then `-s 1423`. Who
   answers, and why is this tunnel able to tell h1 when GRETAP in lab
   11.2 was not?
7. Count the bytes between the outer IP header and the inner IP
   header, and compare with a GRE tunnel doing the same job (lab
   11.1). What did the extra bytes buy here?
8. Optional, if your kernel has the `l2tp_eth` module (`modprobe
   l2tp_eth`): build the same connection with the two `ip l2tp`
   commands above on each router, addresses on the `l2tp0` interfaces,
   and capture on core. Find the session ID in the packet. Then add
   `cookie` values and find those.

Then run `netlab check`.

## Review questions

<details><summary>A VXLAN-only device receives a Geneve packet on port 6081, and a Geneve device receives one whose options it has never heard of. What happens in each case?</summary>

The VXLAN device does not receive it at all: it listens on another
port, and the formats are not compatible (Geneve's first byte is
version and option length, VXLAN's is flags). The Geneve device reads
Opt Len, skips that many bytes and processes the payload, ignoring
options it does not know, unless the C bit says a critical option is
present that it cannot interpret, in which case it must drop the
packet. That rule is what lets new options be deployed without
breaking old receivers and without being silently ignored when they
matter.
</details>

<details><summary>ra pings 10.11.50.2 through gnv0 for the first time. Which packets cross the core, in order?</summary>

An ARP request: a broadcast Ethernet frame from gnv0's MAC address,
asking for 10.11.50.2, inside Geneve inside UDP to 203.0.113.1. Then
rb's ARP reply the same way back. Then the echo request and reply, as
IP packets inside Ethernet frames addressed to the MAC addresses just
learned. The device has only one remote, so "broadcast" needs no flood
list: everything goes to that remote.
</details>

<details><summary>What is an L2TPv3 cookie good for, and what not?</summary>

It lets the receiver discard data packets that reach it by mistake
(a stale session ID after a restart, a misconfigured peer) or that an
off-path attacker injects without having seen the traffic: guessing 64
random bits is impractical. Anyone who can observe a single packet has
the cookie, and nothing protects the payload. For confidentiality or
real authentication L2TP is run inside IPsec.
</details>

<details><summary>You see UDP port 1701 traffic from a home router to its ISP. What is probably inside, and what will not be visible there?</summary>

L2TPv2 carrying the subscriber's PPP session: PPP LCP and
authentication (PAP or CHAP) at the start, then IPCP, then the user's
IP packets in PPP frames. Unless the ISP adds IPsec, all of it is
readable, including a PAP password. What is not there is any Ethernet
header of the subscriber's LAN: PPP is a point-to-point layer 2 of its
own.
</details>

<details><summary>You need to connect two sites' routers over the internet and have every tunnel type of this module available. What do you choose, and what is missing whatever you choose?</summary>

For routed traffic, the smallest thing that works: IPIP, or GRE if
several tunnels, non-IPv4 payloads or a routing protocol's multicast
are needed. A layer-2 tunnel only if the two sites really must share a
broadcast domain. If the path contains NAT or filters that pass only
TCP and UDP, a UDP-based encapsulation. What is missing in every case
is protection: none of these authenticates the peer or hides the
traffic. Over a network you do not trust, the tunnel goes inside IPsec
or is replaced by WireGuard (module 12).
</details>

## Going deeper

- RFC 8926 (Geneve), RFC 7364 and RFC 7365 (the problem statement and
  framework for network virtualisation overlays)
- RFC 3931 (L2TPv3), RFC 2661 (L2TPv2), RFC 4719 (Ethernet over
  L2TPv3)
- `drivers/net/geneve.c`, `include/net/geneve.h`, `net/l2tp/`,
  `Documentation/networking/l2tp.rst`
- `man 8 ip-link` (geneve), `man 8 ip-l2tp`
- OVN's architecture document, for what a control plane puts into
  Geneve options
- NVGRE (RFC 7637) and STT, to see two more ways the same eight bytes
  were arranged
