# 8.3 NAT: masquerade, port forwarding, hairpin

## Why this matters

Nearly every IPv4 packet that leaves a home or an office has its source
address rewritten on the way out, and nearly every service reachable
"from the Internet" behind such a router is reached through a rewritten
destination. Network address translation is what the routers you will
take apart spend most of their rules on, and the source of a whole
family of faults: the port forward that works from outside but not from
inside, the protocol that breaks behind NAT, the change to a rule that
has no effect on a running flow.

NAT is also not a separate machine inside the kernel. It is connection
tracking (lab 8.2) plus one idea: write down, in the connection's entry,
that the two directions do not look alike.

## Concepts

**The problem.** Addresses in 10.0.0.0/8, 172.16.0.0/12 and
192.168.0.0/16 are private: any number of networks use them, and no
router on the Internet has a route to them. A packet from 192.168.8.11
can be delivered to a public server, but the answer cannot come back,
because the server would address it to 192.168.8.11.

**Source NAT.** The gateway replaces the private source address with its
own public one as the packet leaves, and remembers that it did. The
server sees a connection from the gateway and answers the gateway; the
gateway looks the answer up, puts the private address back as
destination, and forwards it.

```
 h1 192.168.8.11:46494 -> 203.0.113.50:8080      as h1 sends it
    203.0.113.1:46494  -> 203.0.113.50:8080      as it leaves gw
    203.0.113.50:8080  -> 203.0.113.1:46494      the server's answer
    203.0.113.50:8080  -> 192.168.8.11:46494     as gw delivers it to h1
```

The memory is the conntrack entry. Its reply tuple is not the mirror of
the original one any more:

```
tcp  src=192.168.8.11 dst=203.0.113.50 sport=46494 dport=8080  |  reply src=203.0.113.50 dst=203.0.113.1 sport=8080 dport=46494
```

Many inside hosts share one public address because the *ports* tell
their flows apart. If two of them use the same source port to the same
server, the gateway changes the port of the second as well. This is why
NAT is often called NAPT or PAT.

`masquerade` is source NAT that takes whatever address the outgoing
interface has at the moment, for links whose address is assigned by DHCP
or PPP. `snat to 203.0.113.1` names the address and is the choice when it
is fixed.

**Destination NAT.** The mirror image, for connections that arrive: a
packet to the gateway's public address and some port has its destination
replaced by an inside host's address (and perhaps another port). This is
a *port forward*. The inside server sees the real client address, and
its answers are un-translated on the way out by the same entry.

**Where each happens.** The destination must be rewritten before the
routing decision, or the packet would be delivered to the gateway itself:
destination NAT sits in **prerouting** (and in output, for the gateway's
own connections). The source is rewritten as late as possible, after
routing and filtering: **postrouting**. Two consequences:

- filter rules in the forward chain see the packet with its *new*
  destination and its *old* source;
- destination NAT is not permission. With a default-drop forward chain
  the forwarded connection also needs a rule that accepts it; `ct status
  dnat accept` matches exactly the connections a dnat rule touched.

**Only the first packet consults the rules.** The chains of type `nat`
are evaluated once per connection, for the packet that creates the
entry. The decision is stored in the entry, and every later packet, in
both directions, is translated from there without looking at a rule.
Changing a NAT rule therefore does not affect flows that already exist
(lab 8.6 has you meet this).

**Hairpin.** An inside client uses the *public* address of a port
forward, for example because a DNS name points there. Two things are
needed, and the second is the one people miss:

1. The dnat rule must also apply to packets arriving from the inside
   (it must not be restricted to the outside interface).
2. The connection must also be source-NATed. Otherwise this happens:

```
 h1 192.168.8.11 -> 203.0.113.1:80        h1's SYN, to gw
 gw rewrites the destination: -> 192.168.8.80:8080, forwards it to web
 web 192.168.8.80:8080 -> 192.168.8.11    web answers h1 directly: same LAN
 h1: a SYN-ACK from 192.168.8.80? I am connecting to 203.0.113.1.  -> RST
```

The answer bypasses the gateway, so it is never translated back. Making
the gateway the source of the forwarded packet forces the answer to
return through it. The price: web sees every hairpin client as the
gateway.

**What NAT breaks.**

- Connections can only be opened from the inside, or to forwarded ports.
  Peer-to-peer applications need tricks (hole punching, UPnP/NAT-PMP port
  mapping requests to the router, relays).
- Protocols that carry addresses or ports in their payload (FTP, SIP,
  some VPN and game protocols) announce the private address to the other
  side. Conntrack *helpers* parse and rewrite a few of them.
- The mapping is state with a timeout. An idle connection whose entry
  expired is dead although both ends think it is open; hence TCP
  keepalives and the periodic "keepalive" packets of VPNs.
- Per-address policies and logs on the server side see one address for
  many users.

It is not a security feature by design, but in practice the "nothing
opens from outside" effect is the only firewall many networks have.
IPv6 removes the need for NAT, which is why an IPv6 firewall on the
router matters.

## In the kernel and in C

- NAT registers at four hooks: prerouting and output at priority
  `NF_IP_PRI_NAT_DST` (-100), postrouting and input at
  `NF_IP_PRI_NAT_SRC` (100). The functions are in
  `net/netfilter/nf_nat_proto.c` (`nf_nat_ipv4_pre_routing()`,
  `nf_nat_ipv4_out()`, ...), all built on `nf_nat_inet_fn()`.
- `nf_nat_inet_fn()` looks at the packet's conntrack entry. If the entry
  is new and NAT has not been set up for this hook's direction yet, it
  runs the nat chains registered there. A `dnat`/`snat`/`masquerade`
  statement calls `nf_nat_setup_info()`, which computes the new tuple
  and **changes the entry's reply tuple** to match. If no rule matched, a
  null mapping is recorded. Either way the entry is now marked done
  (`IPS_SRC_NAT_DONE` / `IPS_DST_NAT_DONE`), and later packets skip the
  chains.
- Choosing the tuple: `get_unique_tuple()` keeps the original source port
  if the resulting reply tuple is not already in use by another entry and
  otherwise searches the port range for a free one
  (`nf_nat_l4proto_unique_tuple()`).
- Rewriting the packet: `nf_nat_packet()` → `nf_nat_manip_pkt()` changes
  address and port and fixes the checksums incrementally
  (`inet_proto_csum_replace4()`), for every packet of the flow, in the
  direction its entry says.
- `masquerade` (`nf_nat_masquerade_ipv4()`) picks the source with
  `inet_select_addr()` on the output device, and registers a notifier
  that removes all entries masqueraded on an interface when the interface
  goes down or loses the address, so stale mappings do not outlive a
  reconnect.
- ICMP errors are translated too, including the header quoted inside
  them (`nf_nat_icmp_reply_translation()`), which is why traceroute and
  path MTU discovery work through NAT.
- Inspecting: `conntrack -L` shows both tuples of every entry; one whose
  reply tuple is not the mirror image of the original is NATed, and
  `conntrack -L -j` lists only those. This course's `ct.py list` reads
  the same table over netlink and marks such entries SNAT or DNAT.
- In firmware: the rules are in the `nat` table of an `iptables-save`
  dump: `-A POSTROUTING -o eth0.2 -j MASQUERADE`,
  `-A PREROUTING -i eth0.2 -p tcp --dport 8080 -j DNAT --to-destination
  192.168.1.10:80`. A UPnP daemon (`miniupnpd`) adds DNAT rules at the
  request of any inside host, into chains of its own; read which chain
  those requests end up in and what restricts them. Vendor "fast path"
  modules keep their own copy of the conntrack NAT decision so that later
  packets skip netfilter altogether (module 15).

## Lab

```
 h1  .11 --+                                             +-- ext  .50
 h2  .12 --+-- sw1 -- eth0 gw eth1 -- sw2 ---------------+
 web .80 --+   192.168.8.0/24  .1 | .1   203.0.113.0/24  +-- ext2 .51
```

The inside hosts use gw as their default gateway. The outside hosts have
no route to 192.168.8.0/24. `netlab status` lists the services and the
probe and conntrack commands.

1. From h1, ping ext and connect to its service, with captures on gw's
   eth0 and eth1 and on ext. How far does the request get, and how far
   the answer? What is ext trying to do with it?
2. **Checked task.** Give the inside access to the outside by source NAT
   on gw. Capture on ext again: which address does it see?
3. Hold a connection from h1 to ext open and list gw's conntrack table.
   Read both tuples of the entry. Then connect from h1 and from h2 at the
   same time using the same source port (the probe takes a source port as
   its last argument): what does ext see?
4. **Checked task.** Forward 203.0.113.1 port 80 to web's port 8080. Test
   from ext and ext2. Capture on web: which source address do the
   connections have? Nothing else on the inside may become reachable.
5. Add `policy drop` to a forward filter chain on gw for a moment, with
   only the established/related rule and "inside to outside" accepted.
   The port forward stops working. Which destination address and port
   does the forward chain see? Allow it properly, then remove the chain
   again or keep it.
6. **Checked task.** From h1, connect to 203.0.113.1 port 80. Capture on
   h1 and explain every packet you see. Make it work.
7. Look at the hairpin connection's conntrack entry: both of its tuples
   differ from the plain mirror image. Which addresses does web see?

Then run `netlab check`.

## Review questions

<details><summary>A port forward works from the Internet, but users inside the network cannot reach the service under its public name. What is happening on the wire, and what are the two usual fixes?</summary>

The inside client's packet to the public address is destination-NATed and
forwarded to the server, with the client's inside address as source. The
server answers the client directly over the LAN. The client receives a
packet from the server's inside address for a connection it opened to the
public address, and resets it. Fixes: hairpin NAT on the router (source
NAT for connections from the LAN that were redirected back into the LAN),
or split DNS, so that inside clients resolve the name to the inside
address and never involve the router.
</details>

<details><summary>You change a DNAT rule to point at a new server. New clients reach the new server; one long-running client keeps reaching the old one. Why, and for how long?</summary>

NAT rules are consulted for the first packet of a connection only; the
translation is stored in the conntrack entry. The long-running client's
entry was created under the old rule and keeps translating to the old
server for as long as it exists. Every packet refreshes its timeout, so
it lives until the flow stops for longer than the timeout (30 s to 120 s
for UDP, days for an established TCP connection) or someone deletes the
entry with `conntrack -D`.
</details>

<details><summary>In which hook, and why there, is each kind of NAT done?</summary>

Destination NAT in prerouting: the routing decision comes next and must
be made with the new destination, otherwise the packet would be delivered
to the router's own stack. Source NAT in postrouting: after routing has
chosen the outgoing interface (masquerade needs it to pick the address),
and after filtering, so that filter rules can still match the real
source. For packets the router itself sends, the same two jobs are done
in output and, for replies arriving, input.
</details>

<details><summary>Two inside hosts open connections from the same source port to the same server and port. How does the gateway keep them apart?</summary>

After source NAT both would have the identical tuple on the outside:
same public source address, same source port, same destination. The
reply tuples would collide in the conntrack table. For the second
connection the gateway therefore also rewrites the source port to one
that is free, and records that in its entry. The server sees two
connections from the same address with different ports; each answer
matches exactly one entry.
</details>

<details><summary>Why does an FTP data connection, or a SIP call, fail through a plain NAT although the control connection works?</summary>

The protocol tells the peer, inside its payload, which address and port
to connect to for the second channel, and it tells it the private address
the client knows itself by. NAT rewrote the IP header, not the payload.
The peer either tries to reach an unroutable address or, if it does reach
the gateway, arrives as an unsolicited `new` connection with no mapping.
A conntrack helper for the protocol parses the control channel, rewrites
the announced address, and creates an *expectation* so that the incoming
second connection is `related` and gets translated.
</details>

## Going deeper

- `man 8 nft`: "NAT STATEMENTS" (`snat`, `dnat`, `masquerade`, `redirect`,
  port ranges, `persistent`, `fully-random`)
- RFC 3022 (traditional NAT), RFC 4787 and RFC 5382 (how a NAT should
  behave for UDP and TCP: mapping and filtering behaviour, timeouts),
  RFC 6887 (PCP) and the UPnP IGD port mapping service
- `net/netfilter/nf_nat_core.c` (`nf_nat_setup_info`,
  `get_unique_tuple`), `nf_nat_proto.c`, `nf_nat_masquerade.c`
- `conntrack -E -e NEW` to watch mappings being created; `conntrack -D`
  to delete them
- `ct original ip daddr` and `ct status dnat` in filter rules: matching
  on what the packet looked like before NAT
- Carrier-grade NAT (RFC 6598, 100.64.0.0/10): the same thing done by the
  provider, in front of your router's NAT
