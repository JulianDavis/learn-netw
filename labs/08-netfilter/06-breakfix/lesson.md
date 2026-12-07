# 8.6 Break/fix: firewall and NAT faults

## Why this matters

A gateway's ruleset is a program, and it fails like one: a statement in
the wrong order, a case nobody handled, and state left over from an
earlier version. The symptoms are all the same ("it times out"), and the
ruleset usually *looks* right, because each rule on its own is.

This lab is a gateway with four such faults at once. None is exotic:
each is a mistake found on production firewalls and in shipped firmware.
The fourth cannot be found by reading the rules at all, because the
rules are correct. Finding it requires the idea this whole module has
been building: rules decide about the first packet of a flow, and the
connection table decides about the rest.

## Concepts

**A method, not a guess.** For "A cannot reach B through the gateway",
answer these in order, and stop at the first surprise:

1. *Does the packet arrive at the gateway?* Capture on the inbound
   interface.
2. *Does it leave?* Capture on the outbound interface. If yes, with which
   addresses and ports: what did NAT do to it?
3. *Does the answer come back to the gateway, and does the answer
   leave?* The same two captures, other direction. A handshake has three
   packets and each crosses the gateway; "the SYN gets through" is one
   third of an answer.
4. *If a packet arrives and does not leave: which rule took it?* Counters
   or `nft monitor trace` (lab 8.1). The last trace line for the packet
   names the chain and the rule or policy.
5. *If the rules say one thing and the packets do another:* read the
   connection table.

**Where a ruleset typically goes wrong.**

| Fault | Symptom | Why |
|---|---|---|
| no `ct state established,related accept` | connections open from one side time out, though "inside to outside" is allowed | the answers travel in the other direction, where no rule allows them |
| NAT rule without a filter rule | a port forward exists and nothing arrives | `dnat` only rewrites; the rewritten packet then has to pass the forward chain like any other |
| rule order | an accept that never counts a packet | an earlier rule already gave the final verdict; a chain is read top to bottom and stops at the first accept or drop |
| filter written for the packet before NAT | a rule matching the public address or port never matches in forward | destination NAT has already happened (priority -100, before filter at 0) |
| stale connection-tracking entry | a changed NAT rule has no effect on a flow that is already running | NAT is decided once per flow and stored in the entry |

**Rules that never match are visible.** `nft list ruleset` with `counter`
in the rules shows packets and bytes per rule. A rule whose counter stays
at zero while its traffic is flowing is either wrong or shadowed by a
rule above it. Adding `counter` to a suspect rule is cheap and safe.

**NAT is per flow.** The `nat` chains are consulted for a packet that
creates a new conntrack entry. The decision is written into the entry as
its reply tuple, and every later packet of the flow, in both directions,
is translated from the entry without any rule being looked at. Three
consequences:

- Changing or deleting a NAT rule does not affect flows that already
  exist.
- `nft flush ruleset` removes rules. The connection table is a different
  subsystem and keeps its entries.
- An entry lives as long as packets keep refreshing it. A UDP flow that
  only ever goes one way has a 30-second timeout, but a sender that
  transmits every few seconds from the same source port keeps it alive
  indefinitely. Long-lived UDP flows are common exactly where this hurts:
  syslog, telemetry, SIP registrations, VPN tunnels.

The cure is to delete the entry (`conntrack -D` with a filter, or `-F`
for all of them); the next packet is then `new` and is evaluated against
today's rules. The same mechanism explains why a host that was just
blocked by a new *filter* rule keeps its open connections if the
established rule comes first, and why "I fixed the rule and it still
does not work" is sometimes true.

**Accepting what was forwarded.** A forward rule for a port forward can
name the internal address and port (the packet as it looks after DNAT),
or say it in terms of the connection: `ct status dnat accept` matches
packets of connections that a `dnat` rule rewrote, whatever the target.
The second form cannot drift apart from the NAT rules.

## In the kernel and in C

- The NAT hook functions (`nf_nat_ipv4_pre_routing()`,
  `nf_nat_ipv4_out()` and so on, ending in `nf_nat_inet_fn()`) look at
  the packet's conntrack entry. Only if the entry has no NAT set up for
  this direction yet (`nf_nat_initialized()` is false) do they run the
  nat chains; a `dnat` or `masquerade` statement then calls
  `nf_nat_setup_info()`, which alters the entry's reply tuple and sets
  `IPS_DST_NAT` or `IPS_SRC_NAT`. For every packet, new or not,
  `nf_nat_packet()` rewrites the headers from the entry.
- An entry's lifetime is `ct->timeout`, refreshed by
  `nf_ct_refresh_acct()` on each packet. For UDP,
  `nf_conntrack_udp_packet()` uses `nf_conntrack_udp_timeout` (30 s)
  until a reply has been seen, and `nf_conntrack_udp_timeout_stream`
  (120 s) afterwards.
- A flow that never saw a reply does not have `IPS_ASSURED`; such
  entries are the ones evicted first when the table is full
  (`early_drop()`).
- `conntrack -L` lists, `-D` deletes entries matching a filter
  (`-p udp -s ADDR --dport N`), `-F` flushes, `-E` follows events. They
  are ctnetlink requests (`NFNL_SUBSYS_CTNETLINK`,
  `IPCTNL_MSG_CT_GET` / `IPCTNL_MSG_CT_DELETE`) on a
  `NETLINK_NETFILTER` socket. If the tool is not installed, this
  course's `ct.py list` and `ct.py flush` send the same requests.
- Rule evaluation is `nft_do_chain()`: rules in order, each rule's
  expressions in order, until an expression sets a verdict other than
  "continue". `drop` and `accept` end the chain; nothing below is
  evaluated. New rules go to the end with `nft add rule` and to the top
  with `nft insert rule`; `position` or `index` places them elsewhere,
  and `nft -a list ruleset` shows the handles to refer to.
- Firmware: the same faults in the iptables spelling. Things to check in
  an extracted rule script: the order of `-A INPUT` lines around a
  management port (an early `-j DROP` or `-j ACCEPT` decides, later
  lines are decoration); whether each `-t nat -A PREROUTING ... -j DNAT`
  has a matching `-A FORWARD` accept and how wide that accept is; and
  whether a script that changes NAT rules at run time (UPnP daemons,
  "port triggering", failover between WAN links) also deletes
  the affected entries (`conntrack -D`, or ctnetlink from C). If it does
  not, old mappings survive the change, which is sometimes a
  bug and sometimes an exposure: a forward the user deleted that still
  works for the peer that was using it.

## Lab

```
 h1   .11 --+                                   +-- ext    .50
 web  .80 --+                                   +-- admin  (see status)
 log1 .91 --+-- sw1 -- eth0 gw eth1 -- sw2 -----+-- sensor .60
 log2 .92 --+   192.168.86.0/24  .1 | .1  203.0.113.0/24  +-- rogue  .99
```

`netlab status` lists what gw is supposed to do, in five points, with
this run's addresses and port. Four things are broken. rogue is an
outside host that knows a route to the inside network; the others
outside do not.

1. Read gw's ruleset once, top to bottom, before testing anything, and
   write down what you expect to fail. Then test each of the five points
   with the probe command and compare.
2. **Inside to outside.** h1 cannot connect to ext. Capture on gw's eth1
   while h1 tries: which packets of the handshake do you see, with which
   addresses? Then find the rule (or absence of a rule) responsible.
3. **The port forward.** ext connects to gw's port 80. Capture on gw's
   eth0: does anything leave towards web? Trace the SYN on gw. Which
   chain ends its journey, and what are its destination address and port
   at that point?
4. **Port 22.** Add `counter` to the rules of the input chain and try
   from admin. Which rule counts the packet?
5. **The sensor.** Readings should arrive at the new collector. Capture
   on both collectors. The NAT rule names the right address. Now list
   the connection table on gw and find the sensor's entry: what does its
   reply tuple say, and what is its timeout doing while you watch?
6. Fix all four. Do not open more than the five points allow: the checks
   also try what must stay closed, including rogue connecting straight
   to inside addresses.
7. After fixing the sensor's flow, look at the table again: a new entry,
   created under the current rules.

Then run `netlab check`.

## Review questions

<details><summary>A gateway allows "inside to outside" in its forward chain, policy drop, and nothing else. What exactly fails when an inside host opens a TCP connection, and what would a capture on the outside interface show?</summary>

The SYN is forwarded: it travels inside to outside, is allowed, and is
masqueraded on the way out. The server's SYN-ACK arrives at the
gateway's outside interface, is translated back to the inside host's
address, and reaches the forward chain travelling outside to inside,
where no rule allows it. Policy drop. The capture on the outside
interface shows SYN out, SYN-ACK in, and then retransmissions of both,
since each side is waiting for the other. The missing rule is
`ct state established,related accept`.
</details>

<details><summary>A port forward rule `tcp dport 80 dnat to 192.168.86.80:8080` is in place, and the forward chain accepts `tcp dport 80`. Why does it still not work?</summary>

The filter rule describes the packet as it was before NAT. Destination
NAT runs in prerouting at priority -100; by the time the packet reaches
the forward hook its destination is 192.168.86.80 port 8080, and
`tcp dport 80` does not match it. Write the rule for the rewritten
packet (`ip daddr 192.168.86.80 tcp dport 8080 accept`) or for the
connection (`ct status dnat accept`).
</details>

<details><summary>You changed a DNAT rule to point to a new server, and a client that sends a datagram every second keeps reaching the old one, hours later. Other clients reach the new one. Explain, and say when it would have fixed itself.</summary>

That client's flow has a conntrack entry created under the old rule,
and the translation is stored in the entry. NAT chains are only
consulted for packets that create a new entry, so the changed rule is
never asked about this flow. Each datagram refreshes the entry's
timeout, so it never expires while the client keeps sending from the
same source port. It would have fixed itself after a pause longer than
the timeout (30 seconds for a UDP flow without replies, 120 with), or
when the client changed its source port. Deleting the entry fixes it at
once. Other clients started new flows after the change.
</details>

<details><summary>Why is "flush and reload the ruleset" not the same as "restart the firewall" from the point of view of existing connections?</summary>

Flushing removes tables, chains and rules. Connection-tracking entries
live in a separate table that the flush does not touch, including their
NAT mappings. After the reload, packets of existing flows find their
entries, are `established`, and are translated as before. On the one
hand this is what makes an atomic reload harmless for traffic in
progress. On the other it means a reload does not enforce a tightened
policy on connections that are already open, nor a changed NAT target.
For that, entries have to be deleted, selectively or all.
</details>

<details><summary>In an input chain you find `iifname "wan" tcp dport 22 drop` followed by `ip saddr 198.51.100.7 tcp dport 22 accept`. What does the second rule do, and how would you show it without sending a packet from that address?</summary>

Nothing, for packets arriving on wan: the first rule gives them a final
verdict and evaluation of the chain ends. The accept can only ever apply
to packets from that address arriving on another interface. To show it,
add `counter` to both rules (or list a ruleset that already has
counters) and watch the accept stay at zero while the drop counts; or
read the chain as the kernel does, top to bottom, stopping at the first
rule whose matches all hold and whose statement is a verdict.
</details>

## Going deeper

- `man 8 conntrack`: `-L`, `-D`, `-F`, `-E`, and filtering by tuple
- `nft monitor trace` and `nft -a list ruleset` (handles), `nft insert
  rule ... position N`
- `net/netfilter/nf_nat_core.c` (`nf_nat_setup_info`, `nf_nat_packet`),
  `net/netfilter/nf_nat_proto.c` (the hook functions)
- `Documentation/networking/nf_conntrack-sysctl.rst`
- `ct status`, `ct original` and `ct reply` in `man 8 nft`: matching on
  what NAT did rather than on what the packet looks like now
