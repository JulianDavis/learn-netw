# 8.2 A stateful firewall with nftables

## Why this matters

Lab 8.1's third task had an awkward moment: to block connections from h1
to h2 but allow the opposite direction, you had to reason about which
packets of whose connection carry which port in which field. A firewall
written that way, packet by packet, is long, fragile and easy to bypass
(an attacker simply sends from source port 80).

The answer, used by every firewall since the late 1990s, is to let the
kernel remember connections. A rule then says "new connections may only
be opened from the inside" and "anything that belongs to an existing
connection passes", and the kernel knows what belongs. This is
**connection tracking** (conntrack), and the same table is what NAT
(lab 8.3) is built on. A home router's whole firewall is about ten such
rules, and after this lab you can read and write them.

## Concepts

**Connection tracking.** At priority -200 in prerouting and output, before
any filter, the kernel looks every packet up in a table of known flows.
A flow is identified by its **tuple**: protocol, source address,
destination address, and for TCP and UDP the two ports (for ICMP echo the
identifier). Each entry stores the tuple of the original direction and
the tuple a reply will have, so a packet of either direction finds it.

The result of the lookup is attached to the packet as its **state**:

| State | Meaning |
|---|---|
| `new` | no entry matched; this packet would start one |
| `established` | belongs to an entry that has seen packets in both directions |
| `related` | not part of a known flow, but caused by one: an ICMP error quoting a packet of a tracked flow, or a secondary connection announced inside one (FTP data) |
| `invalid` | cannot be a legitimate part of anything: a TCP segment with no connection and no SYN, a malformed header, an ICMP error about a flow nobody knows |
| `untracked` | exempted from tracking by a rule at priority `raw` |

This works for connectionless protocols too. For UDP a "connection" is
simply: a datagram went one way, and for a while datagrams with the
mirrored tuple are its answers. Entries expire: 30 s for a UDP flow that
has only been seen in one direction, 120 s once it looks like a
conversation, 5 days for an established TCP connection that is idle,
much less for one that is being opened or closed.

**The shape of a stateful ruleset.**

```
chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept      # 1
    ct state invalid drop                    # 2
    iifname "lan" oifname "wan" accept       # 3: who may start something
}
```

1. Answers, and errors about what we sent, pass. This rule comes first
   because nearly every packet matches it: all but the first of each
   connection.
2. Garbage is dropped before it can match a later, broader rule.
3. Everything after that only ever sees `new` packets, so the remaining
   rules read as a list of who may open a connection to whom.

`related` matters more than it looks. Without it, the ICMP "fragmentation
needed" messages of path MTU discovery (lab 4.4) and "port unreachable"
errors are dropped, and you have built the black hole of lab 4.6
yourself.

**Default drop.** With `policy drop`, what you did not think of is
closed. With `policy accept` and a list of things to block, what you did
not think of is open. Firewalls are written the first way.

**Two chains, two jobs.** A router's firewall has a *forward* chain for
traffic passing through and an *input* chain for traffic to the router
itself: its SSH server, its web interface, its DNS and DHCP service. They
are separate lists. Remember that the input chain also sees the *answers*
to everything the router itself sends, so it too needs the
established/related rule, and that loopback traffic passes input and
output: programs on the router talk to each other over `lo`, and a
default-drop input chain without `iif "lo" accept` breaks them in ways
that are hard to connect to the firewall.

**Not locking yourself out.** On a remote machine, changing a firewall
rule by rule is dangerous: set the policy to drop before the rule that
admits your own SSH session and you are gone. nftables loads a file
**atomically**: `nft -f file` replaces the ruleset in one transaction,
and either all of it applies or none. Write the complete ruleset in a
file that starts with `flush ruleset`, and load that.

**Sets.** A rule can match against a named set instead of a literal:
`ip saddr @mgmt`. The set is changed without touching the rules
(`nft add element inet fw mgmt { 198.51.100.66 }`), lookups are a hash
or tree lookup however large the set is, and elements can carry
timeouts. Block lists, allow lists and "ports this host may use" are all
sets. With iptables the same job is done by the separate `ipset` tool.

**The `inet` family.** A table of family `inet` sees IPv4 and IPv6. One
ruleset then covers both, which avoids the classic mistake of a careful
IPv4 firewall next to an empty IPv6 one.

## In the kernel and in C

- Conntrack's hook functions are `ipv4_conntrack_in()` (prerouting) and
  `ipv4_conntrack_local()` (output), both leading to
  `nf_conntrack_in()`. It builds a `struct nf_conntrack_tuple` from the
  packet and looks it up in a hash table (`nf_conntrack_find_get()`).
- An entry is a `struct nf_conn`. It holds two
  `struct nf_conntrack_tuple_hash`, one per direction
  (`IP_CT_DIR_ORIGINAL`, `IP_CT_DIR_REPLY`), both linked into the same
  hash table, a `status` bit field (`IPS_SEEN_REPLY`, `IPS_ASSURED`,
  `IPS_CONFIRMED`, `IPS_SRC_NAT`, `IPS_DST_NAT`), a timeout and
  per-protocol state.
- The packet gets a pointer to its entry and a
  `enum ip_conntrack_info` in `skb->_nfct`: `IP_CT_NEW`,
  `IP_CT_ESTABLISHED`, `IP_CT_RELATED`, each also in a "reply direction"
  variant. `ct state` in a rule reads that.
- A new entry is only *inserted* into the table when its first packet
  survives all hooks: `nf_conntrack_confirm()` runs last, at postrouting
  and input. A packet your rules drop therefore leaves no entry behind.
- TCP is followed by a state machine of its own
  (`nf_conntrack_tcp_packet()` in `nf_conntrack_proto_tcp.c`) that checks
  flags and sequence numbers against the window; what does not fit is
  `invalid`. ICMP errors are matched to the flow they quote by
  `nf_conntrack_icmpv4_error()`, which parses the embedded header.
- The table and its limits: `conntrack -L` (the conntrack-tools package),
  `/proc/sys/net/netfilter/nf_conntrack_count` and `nf_conntrack_max`,
  and the timeouts as `nf_conntrack_tcp_timeout_established`,
  `nf_conntrack_udp_timeout` and so on in the same directory. A full
  table drops new connections and logs "nf_conntrack: table full,
  dropping packet", a failure mode of small routers under a port scan or
  a busy BitTorrent client.
- nftables sets are `struct nft_set` with a backend chosen by the kernel
  from the set's type and flags: a hash table (`nft_set_hash.c`), a
  red-black tree for intervals (`nft_set_rbtree.c`), a bitmap for small
  key spaces.
- In firmware you will mostly meet the iptables spelling of the same
  rules, in a shell script or an `iptables-save` dump:
  `-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`
  (older: `-m state --state`). Read a dump from the policies (`:INPUT
  DROP`) down, and look for what is accepted before the state rule.
  Things worth a note in a report: an input chain that accepts a
  management port on the WAN interface, a forward chain with policy
  accept, IPv6 chains that are empty.

## Lab

```
 h1 .11 --+                                        +-- srv   .10
          +-- sw1 -- eth0 fw eth1 -- sw2 ----------+-- ext   .66
 h2 .12 --+    10.8.20.0/24   .1 | .1   198.51.100.0/24  +-- admin .77
```

There is no NAT here: the outside hosts have routes to the inside, so
without a firewall everything reaches everything. `netlab status` lists
the services and the probe commands.

Build the firewall on fw, in a table `inet fw`. Write it as a file and
load it with `nft -f`; start the file with `flush ruleset` so that
loading it again replaces what is there.

1. Before any rule: from ext, connect to h1's port 8080. From h1, connect
   to srv. Everything is open.
2. **Forward chain**, policy drop. Inside hosts may open connections to
   the outside; nothing may be opened from the outside to the inside.
   Test both directions, TCP, UDP and ping.
3. Leave out `related` for a moment and send a datagram from h1 to a
   closed port on srv (the probe command, port 9). What does the probe
   report with and without it, and what did srv send?
4. **Input chain**, policy drop. fw must answer ping from everywhere;
   its port 22 must be open to the inside; its port 8080 to nobody. fw's
   own connections to the outside must work, and so must connections fw
   makes to itself over loopback. Test each: several of these fail for
   reasons that are not obvious from the rule you just wrote.
5. **A set.** Create a set `mgmt` of IPv4 addresses in the table,
   containing admin's address, and allow port 22 from the outside for
   source addresses in the set. Then add and remove ext's address with
   `nft add element` / `nft delete element` and watch access follow.
6. While a connection from h1 to srv is open (`nc` or the probe with a
   long timeout), list the connection table on fw. Find the entry, its two
   tuples and its timeout.
7. Add `counter` to each of your rules and generate traffic. Which rule
   handles nearly all packets?

Then run `netlab check`.

## Review questions

<details><summary>Why is `ct state established,related accept` the first rule, and what would go wrong if it were the last?</summary>

For speed: all packets of a connection except the first match it, so
putting it first means the bulk of the traffic is decided by one rule.
For correctness: rules before it apply to every packet, not only to new
connections. A rule such as "drop packets from the WAN to the LAN" placed
ahead of it would also drop the answers to the LAN's own connections.
After the state rule, every remaining rule can be read as a statement
about who may start a conversation.
</details>

<details><summary>A firewall accepts established and new-from-inside but not `related`. Small web pages load; large uploads through a VPN hang. Explain.</summary>

The path through the VPN has a smaller MTU. Large packets from the inside
host carry DF, and the router at the narrow point answers with ICMP
"fragmentation needed". That message is not part of the TCP connection:
it comes from a router's address, not the server's. Conntrack classifies
it as `related` to the connection it quotes. A firewall that does not
accept `related` drops it, the sender never learns the path MTU, and
keeps retransmitting packets that cannot pass: lab 4.6's black hole.
</details>

<details><summary>You add a default-drop input chain on a server, and its local monitoring agent stops reporting, although it only talks to 127.0.0.1. Why?</summary>

Loopback traffic is real traffic to netfilter: a packet from a local
client to a local server passes output and postrouting, is looped back
through `lo`, and then passes prerouting and input. With policy drop on
input and no rule accepting packets that arrive on `lo`, the SYN to
127.0.0.1 is dropped like any other unlisted packet. `iif "lo" accept`
near the top of the input chain is part of every host firewall.
</details>

<details><summary>How can UDP have "established" connections when the protocol has none?</summary>

Conntrack does not need the protocol to have connections; it needs a way
to recognise an answer. For UDP that is the mirrored tuple: after a
datagram from A:p to B:q, a datagram from B:q to A:p within the timeout
is taken as its reply, and from then on the flow is established. It is a
heuristic with a clock: 30 s after the last packet of a one-way flow, or
120 s for one that had replies, the entry is gone and a late "answer" is
a `new` packet again, which the firewall drops.
</details>

<details><summary>What is the practical difference between loading a ruleset with `nft -f` and typing the same rules one by one?</summary>

`nft -f` sends the whole file to the kernel as one transaction. It is
checked completely first; if any line is wrong nothing changes, and if
all is well the old ruleset is replaced by the new one between two
packets. Typed one at a time, each command takes effect immediately, so
there are intermediate states: a policy of drop without the rule that
admits you, or, when replacing a ruleset, a moment with no firewall at
all between the flush and the first rule.
</details>

## Going deeper

- `man 8 nft`: "CT EXPRESSIONS", "SETS", "MAPS" (verdict maps replace long
  rule lists: `tcp dport vmap { 22 : jump ssh, 80 : accept }`)
- `man 8 conntrack`; `conntrack -E` prints events as entries are created
  and destroyed
- `Documentation/networking/nf_conntrack-sysctl.rst`: every timeout and
  limit
- `net/netfilter/nf_conntrack_core.c`, `nf_conntrack_proto_tcp.c`
- `ct helper` and why automatic helper assignment was removed: protocols
  like FTP and SIP that name addresses inside their payload, and what an
  attacker can make a helper open
- `flowtable` in nft: letting established flows bypass most of the stack
  (module 15)
