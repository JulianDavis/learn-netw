# 11.1 IPIP and GRE: a packet inside a packet

## Why this matters

Two sites use private addresses. Between them lies a network that
routes only public ones and that you do not control. A **tunnel** makes
the sites reachable from each other anyway: the router at one site puts
the whole original packet into the payload of a new packet addressed to
the router at the other site, which takes it out again. The network in
between forwards the outer packet and never looks inside.

Everything in this module and the next is a variation on that: GRETAP
and VXLAN carry Ethernet frames instead of IP packets, WireGuard and
IPsec encrypt what they carry. IPIP and GRE are the two plainest forms,
and they are everywhere: in provider backbones, in cloud "transit"
products, between container hosts, as the carrier under IPsec in
site-to-site VPNs, and in embedded devices whose vendor wanted a
management network that follows the device around. When you find
protocol 47 in a capture, or a `gre0` you never created in
`ip link`, this is what you are looking at.

Tunnels also cause a particular class of faults, all of which come from
the header they add: packets that are 20 or more bytes too large,
routes that point into the tunnel they belong to, and filters that pass
TCP and UDP but have never heard of protocol 47. You meet the first two
in lab 11.6.

## Concepts

**Encapsulation.** The tunnel endpoint takes a packet as it is, header
included, and prepends new headers:

```
 IPIP:  | outer IPv4 (proto 4)  | inner IPv4 | payload ...
 GRE:   | outer IPv4 (proto 47) | GRE | inner IPv4 | payload ...
```

The outer source and destination are the two tunnel endpoints. The
inner packet is not changed, apart from what any router does to a
packet it forwards (TTL minus one).

**Underlay and overlay.** The network that carries the outer packets is
the *underlay*; the network the inner packets belong to is the
*overlay*. The underlay needs routes to the endpoints only. In the lab
the core router has no route to any 10.11 network and never gets one.

**A tunnel is an interface.** On Linux each tunnel is a network device.
A route decides that a packet leaves through it; the device's transmit
function does the wrapping and then sends the result through the IP
stack a second time, where a second route lookup, this time for the
outer destination, picks the physical interface. Receiving is the
mirror image: the outer packet is addressed to the router itself, its
protocol number hands it to the tunnel code, and the inner packet
appears as received on the tunnel interface.

A tunnel interface is point-to-point and has no link-layer addresses
(`link/ipip`, flags `POINTOPOINT,NOARP`). It does not need an IP
address to forward packets; a route `via` nothing, just `dev ipip1`, is
enough.

**IPIP** (RFC 2003) is the minimum: protocol number 4 in the outer
header means "my payload is an IPv4 packet". Twenty bytes of overhead,
IPv4 in IPv4 only, and nothing to tell two tunnels between the same
pair of addresses apart. (`sit` is the same idea for IPv6 in IPv4,
protocol 41; `ip6tnl` for anything in IPv6.)

**GRE** (RFC 2784, RFC 2890) inserts a header of its own, protocol
number 47:

```
  0                   1                   2                   3
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |C| |K|S| Reserved0       | Ver |         Protocol Type         |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |      Checksum (optional)      |       Reserved1 (optional)    |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                         Key (optional)                        |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |                 Sequence Number (optional)                    |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- *Protocol Type* is an EtherType: 0x0800 for IPv4, 0x86DD for IPv6,
  0x6558 for an Ethernet frame (lab 11.2). GRE can carry anything that
  has an EtherType, which is the "generic" in its name.
- The flag bits C, K and S say which optional fields follow. Each is
  four bytes. The base header is four bytes, so GRE costs between 24
  and 36 bytes with the outer IP header.
- The *key* is a 32-bit number that lets several tunnels share one pair
  of endpoint addresses: the receiver picks the tunnel by (addresses,
  key). It is an identifier, not a secret. Anyone who can send packets
  with the right addresses and key can inject traffic into the tunnel.
- The *checksum* covers the GRE header and payload. It protects against
  corruption, not against people.

Neither IPIP nor GRE encrypts or authenticates anything. Whoever sits
on the path reads the inner packets as they are.

**The MTU of a tunnel.** The outer packet must fit the underlay's MTU,
so the inner packet can be at most that minus the overhead. Linux sets
the tunnel interface's MTU accordingly when it can tell which interface
the outer packets will use: 1480 for IPIP over a 1500-byte link, 1476
for plain GRE, 1468 for GRE with key and checksum.

A packet larger than the tunnel's MTU is handled like at any router: if
it may be fragmented (DF clear) it is fragmented before encapsulation;
if DF is set the tunnel endpoint drops it and returns ICMP
"fragmentation needed" with the tunnel's MTU. That ICMP message is what
path MTU discovery (lab 4.4) needs, and here it comes from a router at
the edge of your own network. Lab 11.6 is about the case where the
limit is further inside the underlay.

**What the outer header gets.** By default (`ttl inherit`, `pmtudisc`)
Linux copies the inner packet's TTL to the outer header and sets DF on
every outer packet, so that the endpoint learns the path MTU of the
underlay from the ICMP errors that come back. With `nopmtudisc` the
outer DF bit follows the inner packet's instead. A fixed outer TTL is
something you ask for (`ttl 64`), and so is copying the TOS byte (`tos
inherit`).

## In the kernel and in C

- Creating a tunnel is an `RTM_NEWLINK` netlink request with
  `IFLA_INFO_KIND` "ipip" or "gre" and attributes in `IFLA_INFO_DATA`:
  `IFLA_IPTUN_LOCAL`, `IFLA_IPTUN_REMOTE`, `IFLA_IPTUN_TTL` for ipip;
  `IFLA_GRE_LOCAL`, `IFLA_GRE_REMOTE`, `IFLA_GRE_IKEY`, `IFLA_GRE_OKEY`,
  `IFLA_GRE_IFLAGS`, `IFLA_GRE_OFLAGS` for gre
  (`<linux/if_tunnel.h>`). `ip link add ... type gre key N csum` sets
  key and checksum in both directions; `ikey`/`okey` and
  `icsum`/`ocsum` set them separately.
- The older interface, still used by `ip tunnel add` and by small
  embedded tools, is an ioctl on a *fallback device*: `SIOCADDTUNNEL`
  (0x89F1) on `tunl0` or `gre0` with a `struct ip_tunnel_parm`:

  ```c
  struct ip_tunnel_parm {         /* <linux/if_tunnel.h> */
      char          name[IFNAMSIZ];
      int           link;
      __be16        i_flags;      /* GRE_CSUM 0x8000, GRE_KEY 0x2000, GRE_SEQ 0x1000 */
      __be16        o_flags;
      __be32        i_key;
      __be32        o_key;
      struct iphdr  iph;          /* the outer header to put in front: saddr, daddr, ttl, tos, protocol */
  };
  ```

  The fallback devices appear in every network namespace as soon as the
  module is loaded: `tunl0` for ipip, `gre0` and `gretap0` for gre,
  `sit0` for sit. They are not tunnels you configured; they are the
  handle for that ioctl, and the device that receives packets no
  configured tunnel claims, if someone brings it up.
- Transmit: `ipip_tunnel_xmit()` (`net/ipv4/ipip.c`) and `ipgre_xmit()`
  (`net/ipv4/ip_gre.c`) both end in `ip_tunnel_xmit()`
  (`net/ipv4/ip_tunnel.c`), which looks up the route to the outer
  destination, checks the size against that route's MTU
  (`tnl_update_pmtu()`, the origin of the ICMP "fragmentation needed"),
  decides TTL, TOS and DF, and calls `iptunnel_xmit()`, which pushes
  the outer `struct iphdr` and hands the packet to `ip_local_out()`.
  The GRE header itself is built by `gre_build_header()`:

  ```c
  struct gre_base_hdr {           /* <net/gre.h> */
      __be16 flags;
      __be16 protocol;
  };
  ```

- Receive: protocol 4 is registered by `net/ipv4/tunnel4.c`, protocol
  47 by `net/ipv4/gre_demux.c` (`gre_rcv()`). `ip_tunnel_lookup()`
  finds the tunnel device by outer source, outer destination and key,
  trying an exact match first and then tunnels with a wildcard remote
  or local address. `ip_tunnel_rcv()` strips the outer header and
  passes the inner packet to `gro_cells_receive()` with `skb->dev` set
  to the tunnel device, from where it is routed like any received
  packet.
- If no tunnel matches a GRE packet, it is not delivered. In this lab
  the receiving router answers such a packet with ICMP destination
  unreachable, code 3 (port unreachable).
- Counters: `ip -s link show ipip1` gives the usual packets and bytes.
  `ip -s tunnel show` (without a device name) adds per-tunnel error
  columns: `CsumErrs` and `OutOfSeq` on receive; `DeadLoop`, `NoRoute`
  and `NoBufs` on transmit.
- User-space implementations open `socket(AF_INET, SOCK_RAW, 47)` (or
  4) and build the header themselves. In a disassembler: the constant
  47 (0x2f) as third argument of `socket()`, 16-bit stores of 0x0800
  or 0x6558 at offset 2 of a buffer, and flag masks 0x8000 / 0x2000 /
  0x1000 tested against the first 16 bits of what was received. A
  kernel-configuring tool shows the strings "gre0" or "tunl0" and ioctl
  0x89F1.
- GRE's protocol number is one that a NAPT device cannot translate by
  port, and that many packet filters do not pass. PPTP's data channel
  is GRE (an "enhanced" variant with version 1); that is why PPTP needs
  a connection-tracking helper to cross a home router.

## Lab

```
 site A                                              site B
 h1 10.11.1.2 --+                                +-- h2 10.11.2.2
                ra 198.51.100.1 -- core -- 203.0.113.1 rb
 h3 10.11.3.2 --+                                +-- h4 10.11.4.2
```

ra and rb each have a default route to core. core routes between
198.51.100.0/24 and 203.0.113.0/24 and has no route to anything in
10.11.0.0/16. You may look at core, not change it.

`netlab status` shows what to build: an IPIP tunnel for 10.11.1.0/24
and 10.11.2.0/24, and a GRE tunnel with a key (chosen for this run) and
checksums for 10.11.3.0/24 and 10.11.4.0/24.

1. Ping h2 from h1. Capture on core's eth0
   (`netlab sh core tcpdump -lni eth0 -v`): does the request arrive
   there, what does core do with it, and who tells h1?
2. On ra: `ip link add ipip1 type ipip local 198.51.100.1 remote
   203.0.113.1`, bring it up, and add a route for 10.11.2.0/24 with
   `dev ipip1`. Do the mirror image on rb. Look at the result with
   `ip -d link show ipip1`: link type, flags, MTU, and the `ttl` and
   `pmtudisc` settings.
3. Ping again with the capture on core running. Read off, for one echo
   request: the outer addresses and protocol number, the outer and
   inner TTL, the outer and inner total length. Where did the 20 bytes
   go, and why is the inner TTL not 64?
4. `ping -M do -s 1452 10.11.2.2` from h1, then `-s 1453`. Which
   address does the error come from, and which MTU does it report? Now
   you know who enforces the tunnel's MTU, and that h1 is told.
5. Build the GRE tunnel for the other pair of networks, with the key
   from `netlab status` and `csum`. Compare `ip -d link show gre1` with
   ipip1: MTU, and the `ikey`/`okey`/`icsum`/`ocsum` fields.
6. Capture a ping from h3 to h4 on core with `tcpdump -lni eth0 -xx
   proto 47` and decode the GRE header by hand: flag bits, protocol
   type, the checksum field, the key. How long is it? (The checksum
   field may read as not yet computed in a capture taken across veth
   devices; the receiver in this lab accepts the packets all the same.)
7. Change the key on rb's side only (delete gre1 there and re-create it
   with another key), ping from h3, and capture on ra's eth1. What
   comes back from rb? Run `ip -s tunnel show` on rb. Then put the
   right key back.
8. Run `ip link show` on core, which has no tunnels. Which devices are
   there that nobody created?
9. Send a 1400-byte ping through each tunnel, and check that traffic
   for 10.11.2.0/24 really uses the IPIP tunnel and not the GRE one
   (`ip route get 10.11.2.2` on ra).

Then run `netlab check`.

## Review questions

<details><summary>core has no route to 10.11.2.0/24, yet it forwards h1's packets to h2. What does core see, and what would have to be true for core to learn the inner addresses?</summary>

core sees packets from 198.51.100.1 to 203.0.113.1 with protocol 4 or
47, and forwards them by the outer destination like any other packet.
The inner header is payload to it. It could read the inner addresses by
parsing that payload, since nothing is encrypted, and a firewall or an
observer on the path can and does; a router has no reason to.
</details>

<details><summary>Your GRE tunnel has MTU 1468. Account for every one of the 32 bytes.</summary>

20 bytes of outer IPv4 header, 4 bytes of GRE base header (flags and
protocol type), 4 bytes for the checksum and its reserved half, 4 bytes
for the key. 1500 - 32 = 1468. Without `csum` it would be 1472, without
`key` as well 1476. A sequence number (`seq`) would cost four more.
</details>

<details><summary>h1 sends a 1500-byte packet with DF set towards h2. Who drops it, what does h1 receive, and from which address?</summary>

ra drops it: the route for 10.11.2.0/24 leads out of ipip1, whose MTU
is 1480, and the packet may not be fragmented. ra sends ICMP
destination unreachable, "fragmentation needed and DF set", next-hop
MTU 1480, from its own address on h1's LAN. h1 stores 1480 as the path
MTU for that destination (`ip route get 10.11.2.2` shows it) and sends
smaller packets from then on.
</details>

<details><summary>Is a GRE key a security feature?</summary>

No. It is a 32-bit demultiplexing field sent in the clear in every
packet. It keeps tunnels apart and stops accidents (a misrouted or
misconfigured peer's packets do not end up in your tunnel). Anyone who
can observe one packet knows the key, and anyone who can send packets
with the endpoint's source address can inject. If the tunnel must be
protected, it is wrapped in IPsec (lab 12.3) or replaced by something
that authenticates (lab 12.1).
</details>

<details><summary>You find an interface called `gre0` on a device that has no GRE tunnels configured. What is it?</summary>

The fallback device of the `ip_gre` module, created in every network
namespace when the module is loaded. It carries no traffic unless
someone brings it up, in which case it receives GRE packets that match
no configured tunnel. Its presence tells you the module is loaded (or
built in), nothing about configured tunnels. The same goes for `tunl0`
(ipip), `sit0` and `ip6tnl0`.
</details>

<details><summary>Why can two IPIP tunnels between the same two addresses not be told apart, while two GRE tunnels can?</summary>

The receiver chooses the tunnel from the outer header: source,
destination, protocol. IPIP has nothing else. GRE's optional key gives
the receiver one more field to match, so tunnels with different keys
between the same endpoints are distinct devices, each with its own
routes, counters and MTU.
</details>

## Going deeper

- RFC 2003 (IPIP), RFC 2784 and RFC 2890 (GRE, key and sequence
  number), RFC 1701 (the older GRE with more flags, still parsed by
  many implementations)
- `net/ipv4/ip_tunnel.c`, `net/ipv4/ip_tunnel_core.c`,
  `net/ipv4/ipip.c`, `net/ipv4/ip_gre.c`, `net/ipv4/gre_demux.c`
- `include/uapi/linux/if_tunnel.h`
- `man 8 ip-link` (the sections on `ipip`, `gre`), `man 8 ip-tunnel`
- RFC 4459: MTU and fragmentation issues with in-the-network tunnelling
- `fou` and `gue` (`man 8 ip-fou`): the same payloads inside UDP, for
  networks and NICs that handle UDP better than protocol 47
