# 12.5 Break/fix: a hub-and-spoke VPN with four faults

## Why this matters

WireGuard is silent by design. It does not answer packets it cannot
authenticate, it has no connection state to report, and it writes no
log. A misconfigured tunnel does not fail with an error; it simply
carries nothing, or carries small packets and loses large ones, or
works in one direction for one of two sites. "The VPN is up" (the
interface exists, the configuration was accepted) is true in all of
those cases.

What you have instead of error messages is a handful of numbers: the
time of the last handshake, two byte counters and an endpoint per
peer, the table of AllowedIPs, the interface's error counters, the
routing decision for the endpoint, and what a capture on the
underlay shows. Each fault in this lab leaves a distinct signature in
those numbers. Learning to read the signatures is the point; the
fixes are one line each.

The faults are the four that account for most real WireGuard
problems, and three of them have exact counterparts in every other
VPN: a key that one side no longer has, the tunnel's own packets
routed into the tunnel, an MTU that is too large for the path, and
address ranges assigned to the wrong peer.

## Concepts

**Hub and spoke.** Three sites, one WireGuard interface each. The
spokes have a single peer, the hub, with `AllowedIPs 10.12.0.0/16`
(everything in the VPN is reached through the hub) and a route for
that prefix into wg0. The hub has one peer per spoke, each with that
spoke's tunnel address and LAN and nothing else. Traffic between the
spokes is decrypted by the hub, routed, and encrypted again for the
other spoke: the hub sees it in the clear and must have forwarding
enabled.

On the hub, the AllowedIPs are both the map (which spoke gets a
packet for 10.12.51.2) and the anti-spoofing filter between sites (a
packet from s2 may not claim to come from 10.12.51.2). They are only
as good as they are exact.

**Reading `wg show`.**

```
peer: 3kX...=
  endpoint: 198.51.100.1:51820
  allowed ips: 10.12.0.0/16
  latest handshake: 14 seconds ago
  transfer: 1.02 KiB received, 3.71 KiB sent
  persistent keepalive: every 25 seconds
```

- *latest handshake* missing: no handshake has ever completed with
  this peer. Present and recent (under about three minutes while
  there is traffic): the keys match and both directions of the
  underlay work, at least for small packets.
- *transfer*: bytes of WireGuard messages received from and sent to
  the peer, handshakes included.
- *endpoint*: where packets for the peer are sent now. On a responder
  it is filled in from the peer's packets.

**Signature 1: initiations into the void.** No latest handshake,
`0 B received`, and `sent` growing by 148 bytes every five seconds or
so. 148 bytes is one handshake initiation: the interface has
something to send (here the persistent keepalive), has no session,
and is retrying a handshake that nobody answers. The initiations do
leave the machine; a capture on the underlay shows them arriving at
the other side. Causes: the responder does not have this public key
as a peer; the initiator has the wrong public key for the responder
(the initiation is constructed for that key and fails the responder's
first check); or the packets or the answers are filtered on the way.
In every case the responder says nothing. The side that drops the
packets shows nothing in `wg show` either: an unknown key is not a
peer, so there is no line for it.

**Signature 2: sent counter racing, nothing on the wire.** No
handshake, `sent` growing by kilobytes, the interface's `TX dropped`
counter rising, and the capture on the underlay empty. The packets
never leave: the route for the *endpoint's* address leads into the
tunnel (lab 12.4's loop). `ip route get <endpoint>` shows it in one
line. Remember that a route into wg0 only takes effect if AllowedIPs
covers the destination too, so this fault is usually two wrong
entries, a route and an AllowedIPs prefix, and both must go.

**Signature 3: handshake fine, small packets fine, large packets
gone.** WireGuard adds 60 bytes over IPv4 (outer IP 20, UDP 8, type
and reserved 4, receiver index 4, counter 8, tag 16) and pads the
inner packet to a multiple of 16. With wg0's MTU at 1420, the largest
outer packet is 1480 bytes and fits any 1500-byte path, IPv6 underlay
included (1500 - 80). With wg0's MTU at 1500, a full-size inner
packet becomes a 1560-byte outer packet. WireGuard sends its outer
packets *without* the DF bit, so there is no "fragmentation needed"
error and no path MTU discovery on the underlay: the outer packet is
simply fragmented. Where every hop passes fragments, nobody notices
more than a loss of efficiency. Where a firewall drops fragments (and
many do: a non-first fragment has no port numbers to filter on, lab
4.4), exactly the packets above the limit vanish. Pings work, a TCP
handshake works, and the first full-size segment never arrives: the
picture of lab 11.6, with a different cause.

With the right MTU on wg0 the kernel handles oversize inner packets
before encryption, as on any link: a packet with DF set gets an ICMP
"fragmentation needed" (MTU 1420) back from the router, and one
without is fragmented into inner fragments that are then encrypted
one by one. Nothing fragmented appears on the underlay.

**Signature 4: handshakes fine, some addresses dead.** Each spoke
pings the hub's tunnel address, handshakes are recent, and yet hosts
of one LAN are unreachable, perhaps only half of them. Look at the
hub's AllowedIPs (`wg show wg0 allowed-ips`). Two rules explain every
case:

- *A prefix belongs to one peer.* Assigning a prefix that another
  peer of the same interface already has moves it, silently. The
  previous owner's list just gets shorter.
- *Longest prefix wins.* If peer A has 10.12.51.0/24 and peer B has
  10.12.51.0/25, packets for 10.12.51.2 go to B. And packets *from* A
  with source 10.12.51.2 are dropped on arrival, because the lookup of
  that source address finds B: the interface's receive error counter
  counts them.

Either way the damage is in both directions at once, which
distinguishes it from a missing route.

**After a fix, wait.** If you remove a peer on the hub and add it
again, the hub has forgotten the session, but the spoke has not: it
goes on encrypting under keys the hub no longer has, and the hub
drops those packets without a word. The spoke only starts a new
handshake once it has sent data and heard nothing for about 15
seconds. A spoke that had no session at all (it was already retrying)
gets through within five. Do not conclude from the first failed ping
after a change that the change was wrong; watch `latest handshake`.

## In the kernel and in C

- `wg show wg0 dump` prints everything tab-separated (first line the
  interface: private key, public key, listen port, fwmark; then one
  line per peer: public key, preshared key, endpoint, allowed ips,
  latest handshake as a Unix time, bytes received, bytes sent,
  keepalive). `wg show wg0 allowed-ips`, `latest-handshakes` and
  `transfer` print single columns. A latest handshake of 0 means
  never.
- AllowedIPs are a trie per address family in
  `drivers/net/wireguard/allowedips.c`. Inserting a prefix that is
  already present reassigns the existing node to the new peer; that
  is the "moves silently" rule. `wg_allowedips_lookup_dst()` on
  transmit and `wg_allowedips_lookup_src()` on receive are the same
  longest-prefix lookup on different header fields.
- The receive check is in `wg_packet_consume_data_done()`
  (`receive.c`): if the peer found for the inner source address is
  not the peer whose session decrypted the packet, the packet is
  dropped and `rx_errors` and `rx_frame_errors` of the interface are
  incremented. `ip -s link show wg0` shows the first, `ip -s -s` the
  second. On transmit, a destination that no peer's AllowedIPs cover
  is refused with `-ENOKEY` and counted in `tx_errors`.
- The outer packet is sent by `send4()` (`socket.c`) through
  `udp_tunnel_xmit_skb()` with the DF argument 0 and `skb->ignore_df`
  set: fragmentation of the encrypted packet is allowed by
  construction. The padding to 16 bytes never goes beyond the
  interface's MTU.
- The timers are in `timers.c`, with the constants in `messages.h`:
  a handshake initiation is retried after `REKEY_TIMEOUT` (5 s) plus
  jitter, for up to `REKEY_ATTEMPT_TIME` (90 s); a new handshake is
  started when data was sent and nothing has been received for
  `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` (15 s). These numbers are what
  you see in the counters of signature 1 and in the delay after a
  fix.
- WireGuard's only diagnostics beyond the counters are kernel debug
  messages, off by default. On a kernel with dynamic debug they are
  switched on with `echo module wireguard +p >
  /sys/kernel/debug/dynamic_debug/control` and appear in `dmesg`,
  including (rate-limited) lines for handshake initiations that could
  not be authenticated. That is the only place where the *receiving*
  side of signature 1 says anything.
- The provider's filter in this lab is one nftables rule: `ip
  frag-off & 0x3fff != 0 drop`. The low 13 bits of that header field
  are the fragment offset and bit 13 is "more fragments", so the
  expression is true for every fragment, first or later, and false
  for whole packets. Its counter tells you whether your packets are
  the ones being dropped.

## Lab

```
 h1 10.12.51.2 -- s1 203.0.113.1 --+
                                   core --- 198.51.100.1 hub -- h0 10.12.50.2
 h2 10.12.52.2 -- s2 192.0.2.1 ----+
```

wg0 everywhere: hub 10.12.0.1, s1 10.12.0.2, s2 10.12.0.3, port
51820. It was working. Then one spoke's key pair was replaced, and
several people tidied up. There are four faults, spread over hub, s1
and s2, and which machine has which differs from run to run. core
belongs to a provider: look at it as much as you like (`tcpdump`,
`nft list ruleset`), change nothing.

Done means: every host reaches every other, with packets of any
size, without fragments on the core, and no site can send from
another site's addresses.

Work from the outside in, and write down the evidence for each fault
before you fix it.

1. Survey. From each spoke, ping 10.12.0.1. Between the hosts, ping
   each pair in both directions. Run `wg show` on all three routers
   and note, per peer: handshake or not, both transfer counters, and
   how they change over ten seconds.
2. For each spoke without a handshake, decide between signature 1
   and signature 2 before touching anything: watch the counters,
   capture on core (`tcpdump -lni any udp port 51820`), and ask the
   spoke where it sends the hub's packets (`ip route get
   198.51.100.1`).
3. The key. Compare what each spoke uses (`wg show wg0 public-key`)
   with what the hub believes (`wg show wg0 peers`). The spoke's old
   private key is gone, so the fix is on the hub: remove the stale
   peer (`wg set wg0 peer <key> remove`) and add the current one with
   the right AllowedIPs. Note what the hub showed for the failing
   attempts while it was broken.
4. The loop. Remove the route, and ask yourself why the route had any
   effect at all: what else on that spoke mentions the hub's public
   network? Remove that as well.
5. With both spokes pinging 10.12.0.1, repeat the host-to-host pings.
   For what still fails, read `wg show wg0 allowed-ips` on the hub
   line by line against the address plan, and watch `ip -s link show
   wg0` on the hub while a host of the affected LAN pings h0. Fix the
   hub so that each spoke has exactly its tunnel address (/32) and
   its own LAN (/24).
6. Sizes. `ping -s 2000` between each pair of hosts. For a pair that
   fails, capture on core while it runs, and look at the counter of
   the core's rule. Which outer packets are being fragmented, and by
   whom? Compare `ip link show wg0` on the three routers, fix the
   odd one, and repeat the capture: how do 2000 bytes cross the core
   now? Then `ping -M do -s 1472` from a host: who answers, with what
   MTU?
7. Spoofing. On a spoke: `ip addr add 10.12.50.77/32 dev lo`, then
   `ping -I 10.12.50.77` the other spoke's host while capturing
   there. It must not arrive (and after step 5 it does not). Find the
   counter on the hub that records the attempt. Remove the address.
8. After the last change on the hub, time how long each spoke takes
   to come back, and explain the difference with `wg show` on the
   spokes.

Then run `netlab check`. It waits up to 30 seconds for the tunnels
before it judges them.

## Review questions

<details><summary>A spoke shows no handshake, 0 B received, and 148 more bytes sent every five seconds. List the possible causes and the one observation that separates them.</summary>

The initiations are unanswered. Either they do not arrive (wrong
endpoint address or port, a filter on the path, the hub down), or
they arrive and the hub discards them (the hub has no peer with this
public key, or the spoke was given the wrong public key for the
hub), or the hub answers and the response is lost on the way back. A
capture on the hub's underlay interface separates them: nothing
arriving, initiations arriving with no response, or responses
leaving. If initiations arrive and nothing leaves, compare keys:
`wg show wg0 public-key` on each side against the peer entry on the
other.
</details>

<details><summary>Why does WireGuard not tell the initiator that its key is unknown?</summary>

Because an answer to an unauthenticated packet is information and
work given to anyone who can send a UDP datagram: it would confirm
that a WireGuard endpoint exists on that port, let a scanner find
servers, and let an attacker make the server compute and transmit on
demand. Staying silent makes the port indistinguishable from a
filtered one. The cost is the one this lab makes you pay: a
legitimate but misconfigured peer gets no hint, and the receiving
side shows nothing either unless kernel debugging is switched on.
</details>

<details><summary>The route for 198.51.100.0/24 into wg0 is removed and the tunnel comes up. Why is the leftover AllowedIPs entry still a fault?</summary>

On the spoke, AllowedIPs for the hub now include the hub's public
network. Nothing routes those addresses into wg0 any more, so nothing
is sent wrongly; but the entry also authorises *incoming* packets:
the hub (or anyone who controls it) may send packets into this site
with source addresses from 198.51.100.0/24, and they will be accepted
as authentic. AllowedIPs is a filter as well as a map, and a prefix
that is wider than the addresses that really live behind the peer is
a spoofing permission. The same reasoning is why the hub must list
each spoke's own networks and not one prefix covering all sites.
</details>

<details><summary>With wg0 at MTU 1500 on one spoke, which packets are lost, in which direction, and why do the other sites' packets survive?</summary>

Inner packets larger than 1420 bytes that this spoke *sends* into
the tunnel: encrypted, they exceed 1500 bytes, leave as two fragments
because WireGuard does not set DF, and the core drops fragments. In
the other direction the hub's wg0 has MTU 1420: a larger packet is
dealt with before encryption (fragmented if DF is clear, answered
with "fragmentation needed" if it is set), so what the hub sends
always fits. A 2000-byte ping fails anyway, since the echo request or
the reply has to pass the faulty spoke's wg0 on the way out. The
fault is local to one interface, and the symptom depends on the size
and direction of the traffic, which is why it is so often reported
as "the VPN is flaky".
</details>

<details><summary>Why is 1420 the default, when 1440 would do on an IPv4 underlay?</summary>

The outer header may be IPv6, which is 20 bytes longer: 40 + 8 + 32 =
80 bytes of overhead instead of 60. An interface cannot know in
advance which family its endpoints will use, and an endpoint can
change, so the default assumes the worse case and 1500 - 80 = 1420.
Where the path itself is narrower than 1500 (PPPoE at 1492, a tunnel
inside a tunnel), even 1420 is too large and has to be lowered by
hand, because nothing will discover it.
</details>

<details><summary>Peer A has 10.12.51.0/24. An administrator adds 10.12.51.0/25 to peer B to "also allow" B to reach those hosts. What exactly breaks?</summary>

AllowedIPs do not grant access to destinations; they say which
addresses are *behind* a peer. After the change, the lower half of
the /24 is considered to be behind B. Packets for 10.12.51.2 are
encrypted for B and sent there, and packets arriving from A with a
source in 10.12.51.0-127 are dropped as coming from the wrong peer.
Hosts in the upper half still work, and so does A's tunnel address,
so `wg show` and a ping to the gateway look healthy. If B is meant to
reach those hosts, nothing needs to change in A's entry at all: B's
packets are accepted because of B's own source addresses.
</details>

<details><summary>You re-created both peers on the hub. One spoke is back within five seconds, the other takes twenty. Why?</summary>

The first had no working session (its key was unknown) and was
already sending a handshake initiation every five seconds; the next
one after the fix is answered. The second had a valid session and
keeps using it. The hub, having forgotten that session, drops its
data packets silently. Only when the spoke has sent data and received
nothing for 15 seconds does it conclude that the session is dead and
start a new handshake. Nothing is wrong during that time, and nothing
you do on the hub shortens it.
</details>

## Going deeper

- The WireGuard white paper, section 6 (timers and stateless UX): the
  rules behind every delay you measured
- `drivers/net/wireguard/timers.c`, `messages.h` (the constants),
  `allowedips.c`, and `wg_packet_consume_data_done()` in `receive.c`
- `Documentation/admin-guide/dynamic-debug-howto.rst`, for switching
  on WireGuard's debug messages
- `man 8 wg`: the `show` subcommands and `dump`, which are what
  monitoring scripts parse
- Lab 4.4 (fragments and path MTU), lab 11.6 (tunnel MTU faults and
  MSS clamping), lab 12.4 (the routing loop and the fwmark)
- For comparison, the same four faults in IPsec terms: a wrong key
  (`XfrmInStateProtoError`), a policy that captures IKE's own
  packets, ESP overhead against the path MTU, and overlapping policy
  selectors
