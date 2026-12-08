# 11.6 Break/fix: a tunnel that pings but does not work

## Why this matters

Tunnels fail in ways that ordinary links do not, and the two classic
ones are in this lab.

The first: the encapsulated packets are routed into the tunnel that
produced them. It happens whenever somebody adds a route that is a
little too broad ("everything at the other site goes through the
tunnel") or lets a routing protocol advertise the endpoint's own
address across the tunnel. The tunnel stops completely.

The second is worse because the tunnel seems fine: ping works, SSH
logs in, and then a file transfer hangs, a web page loads without its
images, a TLS handshake stalls at the certificate. This is the **path
MTU black hole**. It is, by a wide margin, the most common fault of
every kind of tunnel and VPN, and the reason "MSS clamping" is found in
the configuration of nearly every router that terminates one. Being
able to recognise it from its symptoms in a few minutes is worth more
than any single thing in this module.

Nothing here is specific to GRE. The same faults and the same fixes
apply to IPIP, VXLAN, IPsec, WireGuard and PPPoE.

## Concepts

**A route that covers its own tunnel's endpoint.** A tunnel device
sends its outer packets through the routing table like any other
traffic. If the best route for the outer destination points into the
tunnel device itself, the outer packet would be encapsulated again,
and again:

```
 route:  203.0.113.0/24 dev gre1        <- "the remote site"
 gre1:   remote 203.0.113.1             <- which is inside 203.0.113.0/24
```

Linux detects the immediate case, where the route for the tunnel's
remote address leads out of that same tunnel: it drops the packet and
counts it as a transmit error of the tunnel, in the `DeadLoop` column
of `ip -s tunnel show`. The quickest diagnosis is to ask the routing
table what it would do with the *outer* packet:

```
 ip route get 203.0.113.1        ->  ... dev gre1     wrong
                                 ->  ... via <next hop> dev eth1     right
```

The fix is to remove the broad route, or to add a more specific one
(a /32 for the endpoint via the physical next hop). Lab 12.4 meets the
same problem with WireGuard and a default route, and solves it with
policy routing.

**The path MTU black hole.** Three things have to come together:

1. Somewhere on the path a link carries less than the sender assumes.
   Here: a provider link with an MTU below 1500, and a tunnel that
   takes another 24 bytes.
2. Packets are sent with DF set. TCP does this for all its segments,
   and a Linux tunnel sets DF on its outer packets by default.
3. The ICMP "fragmentation needed" message that should tell the sender
   never arrives: a router does not send it, or a firewall on the way
   back (often on the sender itself) drops it as "unneeded ICMP".

Then small packets pass and packets above the limit vanish without a
trace. Ping uses small packets. A TCP handshake uses small packets.
The first full-size data segment disappears, is retransmitted at the
same size, and disappears again.

**Where the limit must be announced.** With a tunnel there are two
levels of path MTU discovery, and both must work:

- The tunnel endpoint (ra) sends outer packets through the provider.
  If the provider reported its narrow link, ra would learn the path
  MTU to rb and lower what the tunnel accepts. The provider here says
  nothing, so ra never learns it. The remedy is to tell ra: set the
  tunnel interface's MTU to what really fits, the narrowest underlay
  MTU minus the tunnel's overhead.
- The hosts (h1, srv) send inner packets into the tunnel. Once the
  tunnel interface's MTU is right, ra and rb answer too-large DF
  packets with "fragmentation needed" themselves, because they *route*
  into the tunnel. A host that listens adapts.

**A host that does not listen: MSS clamping.** srv's firewall drops
all ICMP but echo. It will never adapt. For TCP there is a way around
it that needs nothing from the hosts: each side announces, in the MSS
option of its SYN, the largest segment it is willing to *receive*, and
the other side never sends more. A router on the path can lower that
number in passing:

```
 h1 --SYN, MSS 1460--> ra --SYN, MSS 1356--> ...... srv
       srv now sends h1 segments of at most 1356 bytes
 h1 <--SYN-ACK, MSS 1356-- ra <--SYN-ACK, MSS 1460-- srv
       h1 now sends srv segments of at most 1356 bytes
```

The value is the MTU the path can carry minus 40 (20 bytes IPv4 header,
20 bytes TCP header). In nftables:

```
 tcp flags syn tcp option maxseg size set rt mtu
```

in a forward chain. `rt mtu` is computed from the routing decision, so
the rule follows the tunnel's MTU without a number in it. In this lab
one such rule on one of the two routers changes the SYN and the
SYN-ACK of a connection, in both directions; verify that in a capture
rather than assuming it for other setups.

Clamping is a workaround with limits. It helps TCP only. UDP-based
protocols (DNS with large answers, QUIC, VoIP, other tunnels) and
anything else with DF set still depend on working path MTU discovery,
or on their own probing (QUIC and modern TCP stacks can probe the path
MTU themselves: `net.ipv4.tcp_mtu_probing`).

**Recognising it.** The signature: `ping` works, `ping -M do -s 1472`
does not and reports no error; TCP connects, then stalls at the first
large transfer, usually in one direction; a capture at the sender shows
the same full-size segment retransmitted with growing gaps. Find the
largest size that passes with `ping -M do -s N` (bisect), add 28, and
you have the path MTU.

## In the kernel and in C

- The loop check is in `ip_tunnel_xmit()` (`net/ipv4/ip_tunnel.c`):
  after the route lookup for the outer destination, `if (tdev ==
  dev)`, the route's output device is the tunnel itself, the packet is
  dropped and `dev->stats.collisions` is incremented. `ip -s tunnel
  show` (no device name) prints that counter as `DeadLoop`; `ip -s
  link show gre1` prints it as `collsns`. Longer loops, through a
  second tunnel, are caught by the transmit recursion limit in
  `net/core/dev.c`.
- The tunnel's view of the path MTU: `tnl_update_pmtu()` compares the
  packet with the MTU of the route to the remote endpoint minus the
  tunnel header. If the inner packet has DF set and is too large, it
  sends `ICMP_DEST_UNREACH` / `ICMP_FRAG_NEEDED` to the inner source
  (`icmp_ndo_send()`). When an ICMP error for an *outer* packet comes
  back, the protocol's error handler (`ipgre_err()`, `ipip_err()`)
  updates the cached path MTU of the underlay route
  (`ipv4_update_pmtu()`), and the next too-large inner packet gets the
  smaller value. No ICMP from the underlay, no update.
- On a host, the result of path MTU discovery is a route exception:
  `ip route get <dst>` shows `cache expires ... mtu N` for ten minutes
  (`net.ipv4.route.mtu_expires`). `ip route flush cache` forgets it.
- TCP: the MSS option is kind 2, length 4, and appears only in
  segments with SYN. Linux derives its own announcement from the
  outgoing interface's MTU (`tcp_advertise_mss()`), or from the
  route's `advmss` attribute if one is set (`ip route ... advmss
  1356`), which is another place to clamp on a host you control.
  `ss -ti` shows `mss`, `pmtu` and `advmss` of a live connection.
- nftables: `tcp option maxseg size set ...` rewrites the option and
  fixes the checksum; `rt mtu` is the expression for "the MTU the
  route allows". The iptables equivalent is `-p tcp --tcp-flags
  SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu` (or `--set-mss N`), and
  that string, or a fixed number like 1360 or 1400 next to "mss", is
  what you look for in a device's firewall scripts.
- Black-hole detection in the sender: with `net.ipv4.tcp_mtu_probing`
  set to 1, Linux TCP reduces its segment size after repeated
  retransmission timeouts and probes upwards again (RFC 4821). It is
  off (0) by default.
- In a capture of a black hole taken at the sender: full-size segments
  with DF, each sent again after the retransmission timer doubles; no
  ICMP. Taken behind the narrow link: nothing of those segments at
  all, only the small ones.

## Lab

```
 h1 10.11.61.2 -- ra 198.51.100.1 -- c1 -- c2 -- 203.0.113.1 rb -- srv 10.11.62.2
```

ra and rb are yours. They are joined by a GRE tunnel, `gre1`, set up
long ago, with routes for each other's LAN. c1 and c2 are a provider's
routers and srv is another team's server: look at them as much as you
like, but the fixes belong on ra and rb. `netlab status` lists what
should work and the commands to try it: a ping, a download, an upload,
and path MTU discovery for h1.

Work from symptom to cause. One way through:

1. Ping srv from h1. Nothing. Follow the packet: does it reach ra
   (capture on ra's eth0), does anything leave ra towards c1 (eth1)?
2. On both routers: `ip -s tunnel show`, `ip -s link show gre1`, and
   `ip route get` for the *other router's public address*. Which
   router is wrong, which route is to blame, and who might have added
   it and why? Remove it.
3. Ping works now. Try the download and the upload from `netlab
   status`. Then `ping -M do -s 1472 10.11.62.2`, and smaller sizes:
   find the largest that passes. What do you conclude about the path,
   and who should have told you?
4. Look at the provider (`ip link` and `nft list ruleset` on c1 and
   c2) and at srv's firewall. You now know the narrow link's MTU and
   why nobody hears about it.
5. Compute the largest inner packet the tunnel can really carry, and
   set gre1's MTU to it on both routers. Repeat `ping -M do -s 1472`
   from h1: what has changed in the answer, and who sends it?
6. Try the upload and the download again. One works now. Capture on
   h1 during the other: which segments are retransmitted? Why does the
   sender on that side never learn?
7. Add MSS clamping on a router. Capture the SYN where it arrives at
   srv and the SYN-ACK where it arrives at h1, and read the MSS
   options. Then both transfers.
8. Check that you did not touch c1, c2 or srv, and that h1 and srv
   still have MTU 1500.

Then run `netlab check`.

## Review questions

<details><summary>ra has `203.0.113.0/24 dev gre1` and gre1's remote is 203.0.113.1. Trace one packet from h1 to srv and say where it dies and which counter records it.</summary>

The packet reaches ra and matches the route for srv's LAN into gre1.
The tunnel builds the outer packet for 203.0.113.1 and looks up a
route for that address. The most specific match is 203.0.113.0/24,
which also points into gre1. The outer packet would have to be sent
through the tunnel that is sending it; the kernel sees that the output
device equals the tunnel device and drops the packet. `ip -s tunnel
show` counts it under `DeadLoop`, `ip -s link show gre1` under
`collsns`. Nothing leaves ra.
</details>

<details><summary>After you set the tunnel's MTU correctly, the upload from h1 works but the download from srv still hangs. Why the difference?</summary>

For the upload, h1 is the sender of large segments. They reach ra,
which routes into gre1, finds them too large with DF set, and sends
"fragmentation needed" to h1. h1 accepts it and sends smaller
segments. For the download, srv sends the large segments; rb answers
them the same way, but srv's firewall drops every ICMP message except
echo, so srv keeps retransmitting at the old size. Path MTU discovery
is only as good as the ICMP path back to each sender.
</details>

<details><summary>Whose behaviour does a clamped MSS in h1's SYN change, and why does that fix the download?</summary>

srv's. The MSS option says "do not send me segments larger than this".
With h1's SYN rewritten to the smaller value, srv never sends a segment
that, with its headers, exceeds what the tunnel carries, so nothing
needs to be dropped and no ICMP needs to be heard. The SYN-ACK
rewritten the same way limits what h1 sends. Neither host knows that
anything was changed.
</details>

<details><summary>The path's narrowest link carries 1400 bytes and the tunnel is plain GRE. What are the tunnel MTU and the TCP MSS, and what if the tunnel had a key?</summary>

Plain GRE adds 24 bytes (20 outer IP, 4 GRE): tunnel MTU 1376. TCP MSS
is that minus 40: 1336. With a key the GRE header is 8 bytes, the
overhead 28: MTU 1372, MSS 1332. TCP options such as timestamps are
taken out of the MSS by the sender itself, so they do not change the
number to clamp to.
</details>

<details><summary>A colleague proposes to "fix" the black hole by allowing fragmentation of the outer packets (`nopmtudisc`). What do you answer?</summary>

It can make things appear to work: outer packets that are too large
are then fragmented by a router with the narrow link, if the inner
packet did not forbid it, and reassembled by the far endpoint. The
price: every large packet becomes two, reassembly costs memory and CPU
on the endpoint, a lost fragment loses the whole packet, and many
firewalls and NAT devices drop fragments because they carry no port
numbers. It also hides the real MTU from the hosts for good. A correct
tunnel MTU plus MSS clamping is cheaper and fails in fewer ways.
</details>

<details><summary>Which traffic does MSS clamping not help, and what do those protocols rely on?</summary>

Everything that is not TCP: DNS over UDP with large answers, QUIC,
RTP, IPsec or WireGuard carried through this tunnel, and ICMP itself.
They rely on ICMP "fragmentation needed" arriving, on the application
keeping its datagrams small (many cap at 1200 to 1280 bytes for this
reason), or on probing the path themselves by sending padded packets
and seeing what gets through.
</details>

## Going deeper

- RFC 1191 (path MTU discovery), RFC 2923 (TCP problems with it, the
  black hole included), RFC 4821 (packetisation-layer probing), RFC
  4459 (MTU and fragmentation in tunnels)
- `net/ipv4/ip_tunnel.c` (`ip_tunnel_xmit`, `tnl_update_pmtu`),
  `net/ipv4/route.c` (`ip_rt_update_pmtu`, route exceptions),
  `net/ipv4/tcp_output.c` (`tcp_advertise_mss`, `tcp_mtu_probe`)
- `man 8 nft` (the `rt` expression and TCP option mangling),
  `man 8 iptables-extensions` (TCPMSS)
- `tracepath` run through a tunnel: note which hops report
  an MTU and which stay silent
- Lab 12.5, where the same fault appears in a VPN with a provider that
  drops fragments
