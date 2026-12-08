# 3.3 Answering ARP: proxy ARP, gratuitous ARP and spoofing

## Why this matters

Lab 3.2 asked questions; this lab answers them. One small program — reply to
ARP requests for an address with a MAC of your choosing — is the same
mechanism behind three very different things: **proxy ARP** (a router or
gateway answering on behalf of hosts it can reach), the client-isolation and
bridging tricks some **VPNs** use, and **ARP spoofing / cache poisoning** when
the address you answer for belongs to someone else. Understanding it from the
responder's side is what lets you recognise it in firmware, reason about why a
segment is misbehaving, and design defences. Everything here runs inside the
isolated lab network; the point is to understand the primitive, not to deploy
it.

## Concepts

**Answering for an address.** Nothing requires that the host answering an ARP
request for IP *X* actually own *X*. The requester believes whatever reply
arrives first and caches `X → sender MAC`. That single fact is the whole story:

- **Proxy ARP** (legitimate): a router answers ARP for addresses that live on a
  *different* segment it can forward to, so hosts on this segment send those
  frames to the router. Linux does this when
  `/proc/sys/net/ipv4/conf/<iface>/proxy_arp` is 1, or per-entry with
  `ip neigh add proxy <ip> dev <iface>`. Used for some DSL setups, for
  split subnets, and to bridge traffic without a real L2 bridge.
- **Spoofing** (attack or redirection): the same reply, but for an address that
  belongs to another host — commonly the gateway. The victim now sends the
  gateway's traffic to the attacker, who can inspect or relay it. The protocol
  cannot tell the two apart; only policy (who is authorised, which address) does.

**Gratuitous ARP (GARP).** An unsolicited ARP message a host sends about *its
own* address, with sender IP = target IP. Two legitimate uses:

- **Announce / update:** after an interface comes up, an IP moves, or a
  failover hands a virtual IP to a new box, the new owner broadcasts a GARP so
  every host and switch updates its mapping immediately instead of waiting for
  a cache to expire. This is how VRRP/keepalived failover redirects traffic in
  under a second.
- **Duplicate address detection (ACD, RFC 5227):** a probe asking "does anyone
  already have this IP?" before committing to it.

**How Linux treats unsolicited replies.** By default Linux will *update* an
existing neighbour entry from an unsolicited reply but will *not create* a new
one — controlled by `arp_accept`. So a GARP refreshes a mapping already in the
cache (which is exactly what failover wants, and also what makes an existing
entry poisonable) but does not populate the cache for hosts you have never
talked to.

**The multi-homed sysctls and "ARP flux".** A Linux host with two interfaces on
the *same* subnet will, by default, answer ARP for either address on either
interface and source requests using any local address — so a peer may learn the
"wrong" interface's MAC. That is ARP flux. The knobs:

- `arp_ignore` — which requests to answer (0 = answer for any local address on
  any interface; 1 = only if the target IP is configured on the receiving
  interface).
- `arp_announce` — which source IP to put in requests (2 = prefer an address on
  the outgoing interface).
- `arp_filter` — answer only if the kernel would route replies back out the
  same interface.

These matter on real multi-homed embedded devices and are a frequent cause of
"it works on one port but not the other."

**Defences, so you can recognise and recommend them.**

- Static `PERMANENT` entries for critical peers (gateway, management host) —
  the kernel ignores ARP for a pinned entry.
- Switch-side **Dynamic ARP Inspection (DAI)**, which validates ARP against a
  trusted DHCP-snooping table and drops forgeries — the real-network answer.
- `arp_notify` to emit a GARP on link-up so legitimate moves converge fast.
- Monitoring for the signatures from lab 3.2 and for a gateway's MAC changing.

## In the kernel and in C

- `arp_process` (`net/ipv4/arp.c`) decides whether to answer a request
  (consulting `arp_ignore`, proxy entries, and whether the target is local) and
  how to handle a reply (`arp_accept`, update-vs-create). Reading it is the
  fastest way to settle "will this host answer?" questions.
- The proxy path checks `pneigh_lookup` for proxy entries and the `proxy_arp`
  flag on the device.
- Your responder lives entirely in userspace on an `AF_PACKET` socket: receive
  requests, swap sender/target, set the opcode to `ARPOP_REPLY`, put your MAC in
  the sender hardware address, send it back unicast. No special privilege beyond
  the raw socket. That is also why a compromised unprivileged-looking process
  with `CAP_NET_RAW` is dangerous on a shared segment.
- In firmware, a loop on an `AF_PACKET`/`SOCK_RAW` socket that writes
  `htons(2)` into the ARP opcode field is an ARP responder; whether it is a
  legitimate proxy or not depends on which addresses it answers for.

## Lab

```
            sw1 (bridge)
      +--------+--------+--------+
      |        |        |
     h1       h2       h3        all on 10.3.3.0/24
   .1        .2       .3
```

`arpd.c` is stubbed. Implement `arpd IFACE IP`: answer every ARP *request* for
`IP` with `IFACE`'s own MAC, forever, until killed. Leave requests for any
other address alone.

1. Build it (`netlab check` builds `bin/arpd`, or `make` by hand).
2. On h1: `./bin/arpd eth0 10.3.3.99`. 10.3.3.99 is an address nobody owns.
3. On h2: `ping -c1 -W1 10.3.3.99`. The ping fails — nothing actually has that
   IP — but check `ip neigh` on h2: it now maps `10.3.3.99 → h1's MAC`, because
   your program answered. You have made a phantom host appear at layer 2.
4. On h2: `ping -c1 -W1 10.3.3.88` (an address your program does *not* answer
   for). Confirm h2 gets no reply and no neighbour entry forms.
5. **Follow-on (not checked), to see poisoning of an existing entry.** First let
   h2 learn h3 normally: `ping -c1 10.3.3.3` from h2, confirm
   `ip neigh` on h2 shows `10.3.3.3 → h3's MAC`. Now run `./bin/arpd eth0
   10.3.3.3` on h1 and send h2 a *gratuitous* reply for 10.3.3.3 carrying h1's
   MAC (extend your tool, or use `arping -A`). Because the entry already exists,
   Linux updates it (`arp_accept` behaviour): h2 now sends h3's traffic to h1.
   Watch it with `tcpdump -l -i eth0 -e` on h1 while h2 pings h3. This only works
   here because it is your own isolated segment — doing it on a network you do
   not own is both an attack and, in most places, a crime; the lab exists so you
   can see the mechanism safely and design against it.

Then run `netlab check`.

## Review questions

<details><summary>You run arpd for the gateway's IP on a segment you don't control. What have you done, and why does it work?</summary>

ARP cache poisoning: victims cache `gateway IP → your MAC` and send their
off-subnet traffic to you. It works because ARP has no authentication — the
first (or latest accepted) reply wins — and because Linux updates an existing
cached entry from an unsolicited reply. It is only legitimate on networks you
are authorised to test.
</details>

<details><summary>Why did the ping to the phantom host 10.3.3.99 fail even though h2 cached the MAC?</summary>

ARP only resolved the layer-2 address. The ICMP echo request then went to h1's
MAC, but h1's kernel has no 10.3.3.99 address configured, so it did not reply.
Answering ARP makes a host *reachable at layer 2*; it does not make it respond
at layer 3.
</details>

<details><summary>A GARP for an address h2 has never seen does not create a cache entry, but one for an address it already has does update it. Which sysctl governs this?</summary>

`arp_accept`. With the default, unsolicited replies update existing entries but
do not create new ones. Setting it changes whether new entries are created from
gratuitous ARP.
</details>

<details><summary>A dual-homed device on one subnet answers ARP on the "wrong" interface. Name the fix.</summary>

ARP flux. Set `arp_ignore=1` (answer only for the target interface's own
address) and `arp_announce=2` (source requests from the outgoing interface's
address), per interface.
</details>

<details><summary>What switch-side control actually stops ARP spoofing, and what does it rely on?</summary>

Dynamic ARP Inspection: the switch checks every ARP against a trusted
IP↔MAC↔port table (usually built by DHCP snooping) and drops anything that does
not match. Host-side static entries help for specific peers, but DAI is the
network-wide defence.
</details>

## Going deeper

- RFC 5227 (IPv4 ACD / gratuitous ARP), RFC 826
- `Documentation/networking/ip-sysctl.rst` (`arp_accept`, `arp_ignore`,
  `arp_announce`, `arp_filter`, `arp_notify`, `proxy_arp`)
- `arping`(8), `ip-neighbour`(8) (`proxy`); `net/ipv4/arp.c`
