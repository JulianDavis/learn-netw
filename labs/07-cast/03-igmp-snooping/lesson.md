# 7.3 IGMP snooping and the bridge multicast table

## Why this matters

To a plain switch a multicast frame is a frame with an unknown
destination, so it goes out of every port, exactly like a broadcast. One
4 Mbit/s camera stream is then delivered to every device on the VLAN,
including the ones on slow links and the ones with small CPUs. Switches
therefore listen to the IGMP conversation between hosts and routers and
send each group only to the ports that asked for it. That is **IGMP
snooping**, and it is on by default in most managed switches and in the
Linux bridge, which means it is on in most home routers, hypervisors and
container hosts.

It is also a dependable source of faults with a recognisable shape: the
stream that plays for a few minutes and then stops, discovery that works
on one switch and not on the next, a device that never gets the stream
although "the network is fine". Each comes from the same few rules, and
this lab has you run into them.

## Concepts

**Snooping.** IGMP is addressed to hosts and routers, not to switches. A
snooping switch reads it anyway, although it is a layer 3 protocol and
the switch works at layer 2, and builds a second forwarding table next to
the MAC table: the **multicast database** (MDB), a list of
(group, port) pairs.

| The switch sees on a port | It does |
|---|---|
| IGMP report for group G | adds (G, port), starts a timer |
| IGMP leave for G | shortens the entry's timer to a second or two; the querier asks whether anyone still wants G, and the entry goes if nobody answers |
| IGMP query | remembers that a multicast router is behind this port |
| data for G | sends it to the ports listed for G, and to all router ports |

**Entries age.** A report is a single unreliable packet, and a host that
loses power sends no leave. So every learned entry has a timer and is
removed when it runs out. Something has to make the hosts repeat their
reports before that: the **querier**. It sends a *general query* to
224.0.0.1 at a fixed interval (125 s by default), and every member
answers with a report for each of its groups, after a random delay of up
to the *query response interval* (10 s). The entry lifetime follows from
those numbers: 2 × 125 s + 10 s = 260 s, so one lost query does not
remove anyone.

The querier is normally the multicast router of the LAN. If several are
present, the one with the lowest IP address does the job.

**No querier, no snooping.** This is the classic fault. On a LAN with no
multicast router, such as a single VLAN with cameras and a recorder,
nobody sends queries. Hosts report once when they join and never again.
The switch then holds a table it cannot keep current, and has two bad
choices: trust it, and cut every stream off when the entries expire, or
distrust it and flood. The Linux bridge takes the second: while it knows
of no querier it does not use the table at all, although the table is
filled in and looks right, and treats every group as unknown.

The cure is to have a querier. A switch can play one itself, sending the
queries without being a router; `mcast_querier` on the Linux bridge, "IGMP
querier" in a switch's configuration. Its queries carry the source address
0.0.0.0 unless it is told to use an address of its own.

**After a querier appears,** the bridge still waits one query response
interval before it trusts the table. Until every member has had its
chance to answer, the table may be incomplete, and using it would cut off
members it has not heard from yet.

**Unknown groups and flooding.** What happens to a group with no entry
depends on whether the table is in use:

| | Group with members | Group with no members |
|---|---|---|
| no querier known | flooded like an unknown group | flooded |
| querier known | sent to member ports and router ports | sent to router ports only |

"Flooded" means: sent out of every port that has per-port multicast
flooding enabled (`mcast_flood`, on by default). A switch owner who turns
that off, to keep unwanted multicast away from devices, has made the
table the only way a frame can get anywhere. Without a querier, that
is nowhere. That is the state of this lab's switch.

**Link-local groups are not snooped.** Groups in 224.0.0.0/24 (mDNS on
224.0.0.251, routing protocols, IGMP itself) never get table entries;
they always take the flooding path. That keeps them working on every
switch regardless of the IGMP state. It also means that turning
`mcast_flood` off on a port silences mDNS there, whether or not the host
joined.

**Router ports.** A multicast router must receive every group, because it
may have to forward groups for receivers elsewhere, and routers do not
send reports for those. The switch treats a port on which it has seen a
query (or a PIM hello) as a router port and sends all multicast there.
The same setting, forced by hand, suits a recorder or monitoring device
that should see everything.

**Devices that do not speak IGMP.** Some embedded receivers put their
network card into all-multicast mode, or program its filter directly, and
never send a report. No switch can learn about them. They get a
**static** MDB entry, configured by hand, which does not age.

**The security side.** IGMP has no authentication. Any host can send a
query, become the port where "the router" is, and from then on receive
every multicast stream on the VLAN; a host with a lower address than the
real querier even takes over the querier role, and can then stop
querying. Any host can also join every group. Managed switches have
per-port controls for this (query filtering, group limits); on the Linux
bridge, `mcast_router 0` on a port makes the bridge ignore queries
arriving there for this purpose.

## In the kernel and in C

- The bridge's multicast code is `net/bridge/br_multicast.c`.
  `br_multicast_rcv()` is called for every multicast frame entering a
  port; it parses IGMP and MLD (`br_multicast_ipv4_rcv()`) and marks other
  multicast that is not link-local as "to router ports only unless a
  member is known".
- A report ends in `br_multicast_add_group()`, which creates a
  `struct net_bridge_mdb_entry` for the group and a
  `struct net_bridge_port_group` for the port, with a timer set to the
  membership interval. Groups for which `ipv4_is_local_multicast()` is
  true are skipped.
- Forwarding: `br_handle_frame_finish()` looks the group up with
  `br_mdb_get()`. If there is an entry or the frame is marked
  routers-only, *and* `br_multicast_querier_exists()` is true, it calls
  `br_multicast_flood()`, which walks the entry's ports and the router
  port list. Otherwise it calls `br_flood()`, which skips ports without
  the `BR_MCAST_FLOOD` flag. Broadcast goes through `br_flood()` as well
  but is governed by a different flag (`BR_BCAST_FLOOD`), so ARP is not
  affected by `mcast_flood`.
- Settings are netlink attributes of the bridge device (`IFLA_BR_MCAST_*`)
  and of each port (`IFLA_BRPORT_*`), and files under
  `/sys/class/net/br0/bridge/` and `/sys/class/net/br0/brif/<port>/`:

  | `ip link set dev br0 type bridge …` | Default | Meaning |
  |---|---|---|
  | `mcast_snooping` | 1 | use the multicast code at all |
  | `mcast_querier` | 0 | send queries when no other querier is heard |
  | `mcast_query_use_ifaddr` | 0 | source the queries from the bridge's address instead of 0.0.0.0 |
  | `mcast_igmp_version` | 2 | version of the bridge's own queries |
  | `mcast_query_interval` | 12500 | centiseconds |
  | `mcast_query_response_interval` | 1000 | centiseconds |
  | `mcast_membership_interval` | 26000 | centiseconds |

  Per port (`ip link set dev p1 type bridge_slave …` or
  `bridge link set dev p1 …`): `mcast_flood` (on), `mcast_router`
  (0 never, 1 learn from queries, 2 always), `mcast_fast_leave`.
- `bridge mdb show` lists the table; `-d` adds the router ports and, with
  `-s`, the timers. `bridge mdb add dev br0 port p1 grp G permanent`
  creates a static entry (`RTM_NEWMDB`, `struct br_mdb_entry`).
- A host that hears an IGMPv2 query switches that interface to version 2
  for a while and answers with version 2 reports, sent to the group
  itself. That is why the reports you see after enabling the bridge's
  querier differ from the version 3 ones in lab 7.2.
- Hardware switches implement the same table in the forwarding ASIC and
  trap IGMP to the CPU; in firmware you find the same vocabulary (mdb,
  mrouter, querier, fast leave) in the CLI strings and in the switch
  driver's API. Cheap chips key the table on the multicast MAC rather
  than the IP group, so the 32 groups that share a MAC (lab 7.2) cannot
  be told apart.

## Lab

```
 src ---- p1 +-------+ p4 ---- idle
 rx1 ---- p2 |  sw1  | p5 ---- mon
 rx2 ---- p3 +-------+ p6 ---- legacy
             10.7.3.0/24  (src .1 ... legacy .6)
```

src sends a datagram to a group ten times a second. rx1 and rx2 have
joined the group and write what they receive to
`/run/netlab/rx1-recv.log` and `rx2-recv.log`. `netlab status` prints the
group, the port, and a command for sending to other groups. The switch's
owner has turned off multicast flooding on every port.

1. Confirm the fault. Capture on src: the stream leaves. Capture on rx1:
   nothing arrives. Is rx1 a member (`ip maddr show dev eth0` on rx1)?
2. Ask the switch what it knows: `netlab sh sw1 bridge mdb show`, then
   `bridge -d link show` and `ip -d link show br0` (look for the `mcast_`
   fields). The table has the right entries. Why is the stream not
   delivered?
3. Capture IGMP on rx1 for a minute (`tcpdump -lvni eth0 igmp`). Who is
   asking the hosts about their memberships?
4. **Checked task.** Make the switch use its table, without turning
   flooding back on. Keep the capture on rx1 running and note the time:
   what does the switch send, from which address to which, what does rx1
   answer, and how long is it until the first datagram of the stream
   arrives? Explain the delay.
5. Check idle: it must get nothing. Send a few datagrams from src to a
   group nobody joined and capture on rx1 and idle.
6. **Checked task.** mon is a recorder that must receive every group,
   joined or not, without joining anything. Configure its port for that
   and look at `bridge -d mdb show`.
7. **Checked task.** legacy needs the stream but never sends IGMP. Give it
   the stream, and only the stream. How is your entry marked in
   `bridge mdb show`, compared with the learned ones?
8. On idle, join some other group with the script `netlab status` names
   (`recv eth0 GROUP PORT` in place of `send …`) and watch
   `bridge -d -s mdb show` on the switch. Stop the receiver: what does
   idle send, what does the switch send in return, and when does the
   entry disappear?
9. Send a datagram from src to 224.0.0.251 and capture on idle and on
   mon. Then clear idle's neighbour cache and ping src from idle. Which of
   the two is affected by `mcast_flood off`, and why not the other?

Then run `netlab check`.

## Review questions

<details><summary>A camera stream on a small switched network plays for about four minutes after the viewer starts and then freezes. Restarting the viewer fixes it for another four minutes. What is wrong?</summary>

The switch does IGMP snooping and there is no querier on the VLAN. The
viewer's join creates an entry, which nothing refreshes because nobody
sends queries, and the switch removes it after the membership interval,
260 s by default. Restarting the viewer sends a new join. Enable the
switch's IGMP querier (or put a multicast router on the VLAN). Turning
snooping off also "fixes" it, at the price of flooding the stream to
every port.
</details>

<details><summary>In this lab the bridge had correct entries for rx1 and rx2 from the start. Why did it not use them, and why does it wait another ten seconds after a querier appears?</summary>

Without a querier the table is only as good as the last join each host
happened to send: members that joined before the switch started, or whose
report was lost, are missing, and nothing would ever add them. Using such
a table would cut off real members, so the bridge treats all multicast as
unknown until a querier exists. After the first query it gives every
member one query response interval, the longest a host may wait before
answering, to get into the table. Only then is a missing entry evidence
that nobody is there.
</details>

<details><summary>After your change, mDNS (224.0.0.251) still does not reach the hosts on this switch, although they could join that group. Why does joining not help?</summary>

The bridge never creates table entries for link-local groups
(224.0.0.0/24): reports for them are ignored, and frames for them always
take the flooding path. Flooding is what the owner turned off per port, so
those frames go nowhere. The table and the querier have no influence on
them. To get discovery back, flooding has to be enabled on the ports that
need it, at the price of those ports also receiving multicast whenever
the table is not in use.
</details>

<details><summary>An attacker on an access port wants to receive a multicast stream it has no business seeing, and then all of them. What does it send in each case, and what stops it?</summary>

For one stream, an IGMP report for the group: the switch adds the port,
since IGMP carries no authentication. For all of them, an IGMP general
query: the switch then regards the port as leading to a multicast router
and sends every group there. With a source address lower than the real
querier's, the attacker also wins the querier election. Defences are
per-port: do not accept queries on access ports (`mcast_router 0` on the
Linux bridge, "IGMP query filtering" or "router guard" elsewhere), limit
the groups and number of groups a port may join, and encrypt streams
that matter.
</details>

<details><summary>Why does a multicast router need to be a "router port" rather than joining the groups it wants?</summary>

It does not know in advance which groups it wants. Its job is to forward
whatever sources on this LAN send, if some receiver elsewhere asks for
it, and a source does not announce itself with IGMP: it just starts
sending. So the router must see the first packet of any group. A switch
therefore sends all multicast, registered or not, to ports where it has
detected or been told there is a router. Lab 7.4 is the router's side of
this.
</details>

## Going deeper

- RFC 4541: considerations for IGMP and MLD snooping switches (the rules
  most implementations follow, including the one about 224.0.0.0/24)
- RFC 2236 section 3 and RFC 3376 section 8: the timers and how the
  membership interval is derived from them
- `man 8 bridge` (`mdb`, `link set … mcast_flood / mcast_router /
  fastleave`), `man 8 ip-link` (the `mcast_*` options of `type bridge`)
- `net/bridge/br_multicast.c`, `net/bridge/br_input.c`
  (`br_handle_frame_finish`), `net/bridge/br_forward.c` (`br_flood`,
  `br_multicast_flood`), `net/bridge/br_mdb.c`
- MLD snooping: the same mechanism for IPv6. Switches that get it wrong
  break neighbour discovery, because solicited-node groups are ordinary
  multicast groups
- `mcast_vlan_snooping` and per-VLAN queriers on VLAN-aware bridges
