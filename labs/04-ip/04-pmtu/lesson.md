# 4.4 Fragmentation and path MTU

## Why this matters

Every link has a largest packet it will carry, and the links along a path do
not agree. IPv4 has two answers: cut the packet into fragments, or refuse to
and tell the sender to send smaller ones. Both fail in characteristic ways.
Fragments confuse firewalls and NAT, cost memory to reassemble, and have been
the basis of attacks since the 1990s. Path MTU discovery depends on ICMP
messages that overzealous filters throw away, which produces the classic "ping
works, SSH works, large downloads hang" fault you will chase in lab 4.6. VPNs,
tunnels and PPPoE all shave bytes off the MTU, so this is the first thing to
suspect on any embedded router.

## Concepts

**MTU.** The maximum transmission unit of an interface is the largest IP packet
(header included) it will send: 1500 bytes on Ethernet. The Ethernet header is
not counted. The **path MTU** between two hosts is the smallest MTU of any link
on the way.

**The fragmentation fields.** Bytes 4 to 7 of the IPv4 header:

| Field | Bits | |
|---|---|---|
| Identification | 16 | the same in every fragment of one original packet |
| reserved | 1 | zero |
| DF | 1 | don't fragment |
| MF | 1 | more fragments follow |
| Fragment offset | 13 | where this fragment's data belongs, in units of 8 bytes |

To fragment a packet, a sender or router copies the IP header onto each piece,
sets the offset, sets MF on every piece but the last, and fixes the total
length and header checksum. Because the offset counts in 8-byte units, every
fragment except the last carries a multiple of 8 bytes of data.

Worked example, MTU 1500: `ping -s 4000` is 4000 bytes of payload plus 8 of
ICMP header, 4008 bytes to carry. Each fragment has room for 1500 - 20 = 1480.

| Fragment | Data bytes | Offset (bytes) | Offset field | MF | Total length |
|---|---|---|---|---|---|
| 1 | 1480 | 0 | 0 | 1 | 1500 |
| 2 | 1480 | 1480 | 185 | 1 | 1500 |
| 3 | 1048 | 2960 | 370 | 0 | 1068 |

tcpdump prints the offset in bytes. Only the first fragment contains the ICMP
(or UDP, or TCP) header. The others are bare data with an IP header in front.

**Who fragments, who reassembles.** The sending host fragments what does not
fit its own interface. A router fragments (or fragments again) what does not
fit the next link, if DF allows it. Reassembly happens **only at the
destination**: fragments travel independently and may take different paths.
The destination collects fragments with the same source, destination,
protocol and identification, and gives up after a timeout
(`net.ipv4.ipfrag_time`, 30 s), discarding what it has.

**Path MTU discovery** (RFC 1191) avoids fragmentation altogether:

1. The sender sets **DF** on its packets.
2. A router that cannot forward one because it is too big drops it and
   returns ICMP "fragmentation needed and DF set" (type 3, code 4), with the
   MTU of the offending link in the ICMP header.
3. The sender records that MTU for that destination and sends smaller packets
   from then on.

Linux keeps the learned value as a per-destination exception to the route. You
can see it with `ip route get <destination>` as `mtu 1400 expires 598sec`. It
is forgotten after ten minutes (`net.ipv4.route.mtu_expires` = 600) so that a
path that improves is rediscovered, and `ip route flush cache` forgets
everything at once.

**What Linux does by default.** Each socket has a path-MTU policy
(`IP_MTU_DISCOVER`). The default, `IP_PMTUDISC_WANT`, means:

- a packet that fits the known path MTU is sent whole, **with DF set**;
- a datagram that is larger is fragmented locally to the known path MTU, and
  the fragments go out **without DF**, so routers may fragment them further.

TCP never produces a packet larger than it believes the path can carry, so
TCP segments always have DF set, and TCP depends on step 2 above working.
`ping -M do` forces DF (and fails locally with "message too long" if the
packet exceeds the known path MTU); `ping -M dont` never sets it.

**Telling the kernel in advance.** A route can carry an MTU:
`ip route add 10.4.41.0/24 via 10.4.4.1 mtu 1400`. Packets using that route are
built to fit 1400 from the start, and nothing has to be discovered. With
`mtu lock 1400` the kernel additionally stops setting DF on that route, which
turns path MTU discovery off for it.

**Why fragments are a security problem.**

- A filter that matches on ports can only do so on the first fragment. Later
  fragments have no transport header. A stateless filter must either pass
  them all or drop them all.
- Fragments can be crafted to overlap, or to split the transport header
  across two fragments, so that a filter and the destination reassemble
  different packets. This is the basis of a family of evasion attacks
  (RFC 1858, RFC 3128). Linux discards a datagram whose fragments overlap.
- Reassembly holds memory for up to 30 seconds per incomplete datagram, which
  invites exhaustion attacks. The kernel caps it
  (`net.ipv4.ipfrag_high_thresh`).
- The 16-bit identification wraps quickly at high packet rates, and an
  attacker who can guess it can inject a forged fragment into someone else's
  datagram. That has been used to poison DNS caches.

For these reasons many networks drop fragments outright, which is one more
reason to avoid creating them.

**IPv6** removes router fragmentation. Only the source may fragment, every
link must carry 1280 bytes, and a router that cannot forward a packet returns
ICMPv6 "packet too big". IPv6 therefore always depends on path MTU discovery.

## In the kernel and in C

- Output: `ip_finish_output()` compares the packet with the route's MTU and
  calls `ip_fragment()` / `ip_do_fragment()` (`net/ipv4/ip_output.c`) when it
  does not fit.
- Forwarding: `ip_forward()` checks `ip_exceeds_mtu()`. If the packet is too
  big and has DF set, it counts `IpFragFails` and calls
  `icmp_send(skb, ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED, htonl(mtu))`.
- Input: `ip_defrag()` (`net/ipv4/ip_fragment.c`) queues fragments in a
  `struct ipq` keyed by source, destination, identification and protocol.
- Learning: an incoming "fragmentation needed" reaches `ipv4_update_pmtu()`,
  which stores the value in a `struct fib_nh_exception` hung off the route's
  next hop. Values below `net.ipv4.route.min_pmtu` (552) are raised to it.
- Counters, read with `nstat -az <name>...`: `IpFragCreates`, `IpFragOKs`,
  `IpFragFails`, `IpReasmReqds`, `IpReasmOKs`, `IpReasmFails`.
- In C: `setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, 4)` with
  `IP_PMTUDISC_DONT` 0, `WANT` 1, `DO` 2, `PROBE` 3. On a connected socket,
  `getsockopt(fd, IPPROTO_IP, IP_MTU, ...)` returns the path MTU the kernel
  currently believes in. A `send()` larger than that on a `DO` socket fails
  with `EMSGSIZE`.
- In a disassembler: `IP_MTU_DISCOVER` is option 10 and `IP_MTU` is 14 at
  level 0. In hand-built headers, the 16-bit field at offset 6 tested against
  `0x4000` is DF, against `0x2000` is MF, and masked with `0x1fff` then
  shifted left by 3 is the offset in bytes.

## Lab

```
 h1 ---------- r1 ========== r2 ---------- h2
   10.4.4.0/24   10.4.40.0/30  10.4.41.0/24
 .2          .1    .1      .2    .1         .2
              MTU 1500 | narrow | MTU 1500
```

The link between the routers has a smaller MTU than the Ethernet on either
side. How much smaller changes every time you start the lab.

1. Capture on h1 (`tcpdump -l -n -v -i eth0 host 10.4.41.2`) and send
   `ping -c 1 -s 100 10.4.41.2`. Is DF set on the request? On the reply?
2. `ping -c 1 -s 4000 10.4.41.2`. Count the fragments leaving h1 and read
   their offsets and flags. Now capture on h2 and send it again: how many
   fragments arrive, and who made the extra ones?
3. Find the path MTU. Start from a clean slate with `ip route flush cache` on
   h1, then send `ping -c 2 -s 1472 10.4.41.2` and read the error. Which node
   sent it? Look at `ip route get 10.4.41.2` afterwards. Why does the second
   ping of the two succeed?
4. Confirm the number another way: with `ping -M do -s <size>`, find the
   largest size that gets through. Relate it to the path MTU.
5. Look at the damage counters: `nstat -az IpFragFails` on r1.
6. **Checked task.** h1 should never send h2 a packet that the path cannot
   carry, and should not need an ICMP error to find that out. Give h1 the
   path MTU in its routing table, for h2's network only. Do not change any
   interface's MTU: h1 must still be able to exchange 1500-byte packets with
   r1. Verify by flushing the route cache and capturing on r1's eth0 while h1
   sends a 3000-byte ping.

Then run `netlab check`.

## Review questions

<details><summary>A UDP application sends 3000-byte datagrams. A firewall on the path passes UDP port 5000 and drops everything else. What arrives?</summary>

Each datagram leaves as three fragments. Only the first has a UDP header with
port 5000, so a stateless port filter passes it and drops the other two, and
the destination can never reassemble anything. The application sees total
loss even though "the port is open". A stateful firewall that reassembles
before filtering avoids this.
</details>

<details><summary>Why does the second of two large pings succeed when the first got "frag needed"?</summary>

The error taught h1 the path MTU for that destination. The second echo
request is larger than that, so under the default policy h1 fragments it
locally to fit and sends the fragments without DF. Nothing on the path needs
to object any more.
</details>

<details><summary>Which hosts on the path know the path MTU after discovery?</summary>

Only the sender, and only for that one destination. Routers keep no per-flow
state about it, and the destination learns nothing about the reverse direction
until it sends something large itself. Path MTU is discovered separately in
each direction.
</details>

<details><summary>What is wrong with "fixing" an MTU problem by lowering the MTU of the host's interface?</summary>

It works for that host, and hides the problem from it. Every other host
behind the same narrow link still has it, the host now sends needlessly small
packets to on-link neighbours, and the next person to debug the network finds
an unexplained odd MTU. The MTU belongs on the route whose path is narrow, or
the path should be fixed.
</details>

<details><summary>In a capture you see three IP packets with the same Identification, offsets 0, 1480 and 1400. What are you looking at?</summary>

The fragment at offset 1400 starts 80 bytes inside the data the first
fragment already supplied (bytes 0 to 1479): the fragments overlap. No correct
sender produces that. It is a crafted packet meant to make two systems
reassemble different contents, or to crash a fragile reassembly routine.
</details>

## Going deeper

- RFC 791 section 3.2 (fragmentation), RFC 1191 (path MTU discovery),
  RFC 4821 (discovery without relying on ICMP), RFC 1858 and RFC 3128
  (fragment attacks), RFC 8900 ("IP fragmentation considered fragile")
- `man 7 ip` (`IP_MTU_DISCOVER`, `IP_MTU`), `man 8 ip-route` (`mtu`, `lock`)
- `net/ipv4/ip_fragment.c`, `net/ipv4/ip_output.c`, `net/ipv4/route.c`
  (`__ip_rt_update_pmtu`)
