# 4.5 IPv6 addressing and SLAAC

## Why this matters

IPv6 is on by default on every Linux system, including the embedded ones whose
vendors only ever tested IPv4. A device that never asked for an IPv6 address
still has one the moment its link comes up, will happily take a global address
and a default route from any machine that sends it a router advertisement, and
may be reachable over IPv6 through a firewall that only has IPv4 rules. The
addresses themselves leak: the classic way of forming them embeds the MAC
address, which identifies the hardware wherever it goes. Knowing how an IPv6
host configures itself tells you what a device exposes without being asked.

## Concepts

**Addresses are 128 bits**, written as eight groups of four hex digits.
Leading zeros in a group may be dropped, and one run of all-zero groups may be
written `::`. `2001:0db8:0004:0005:0000:00ff:fe00:0300` is
`2001:db8:4:5:0:ff:fe00:300`. Almost every subnet is a **/64**: 64 bits of
network prefix, 64 bits of **interface identifier** (IID).

| Prefix | Meaning |
|---|---|
| `::1/128` | loopback |
| `fe80::/10` | link-local: valid on one link only, never routed |
| `fc00::/7` | unique local (private; in practice `fd..`) |
| `2000::/3` | global unicast |
| `ff00::/8` | multicast |
| `2001:db8::/32` | reserved for documentation, used in this lab |

There is **no broadcast** in IPv6. Its jobs are done by multicast groups:
`ff02::1` is all nodes on the link, `ff02::2` all routers.

**Every interface has several addresses.** At the least a link-local one,
`fe80::` plus an IID, created by the kernel as soon as the link is up. A
link-local address is only meaningful together with an interface, so tools
make you name it: `ping fe80::1%eth0`. Global addresses are added on top.

**Where the interface identifier comes from.**

- **Modified EUI-64**, the original scheme: take the 6-byte MAC, insert
  `ff:fe` in the middle, and flip the second-lowest bit of the first byte
  (the universal/local bit). MAC `02:00:00:00:04:00` becomes IID
  `0000:00ff:fe00:0400`, so the link-local address is `fe80::ff:fe00:400`. A
  MAC from a real vendor, `00:1a:2b:3c:4d:5e`, becomes
  `021a:2bff:fe3c:4d5e`. Anyone who sees the address can read the MAC back
  out, and the same IID follows the device to every network it joins.
- **Stable privacy** (RFC 7217): the IID is a hash of the prefix, the
  interface and a secret. It is stable on one network, different on every
  other, and reveals nothing about the hardware.
- **Temporary addresses** (RFC 8981): additional random addresses that are
  replaced every so often and used for outgoing connections.

Linux chooses with `net.ipv6.conf.<if>.addr_gen_mode`: 0 is EUI-64 (the
kernel default), 1 creates no address, 2 is stable privacy using the secret in
`stable_secret`, 3 is stable privacy with a secret the kernel makes up.
Changing the mode adds new addresses. It does not remove the old ones.

**Neighbour discovery** (RFC 4861) is five ICMPv6 message types:

| Type | Name | Purpose |
|---|---|---|
| 133 | Router Solicitation (RS) | host to `ff02::2`: "any routers here?" |
| 134 | Router Advertisement (RA) | router to `ff02::1`: prefixes, default route, MTU |
| 135 | Neighbour Solicitation (NS) | "who has this address?", the job ARP did |
| 136 | Neighbour Advertisement (NA) | the answer |
| 137 | Redirect | as in IPv4 |

All of them are sent with hop limit 255 and receivers discard any that arrive
with less. Since every router decrements the hop limit, 255 proves the message
came from a node on the same link.

**SLAAC** (stateless address autoconfiguration, RFC 4862) is what a host does
with those messages:

1. Link up. The kernel forms a link-local address, marked **tentative**.
2. **Duplicate address detection**: it sends an NS for its own tentative
   address, from the unspecified address `::`. If anyone answers, the address
   is a duplicate, is marked `dadfailed` and is never used. After about a
   second of silence the address becomes usable.
3. The host sends an RS. A router answers with an RA (and sends them
   periodically anyway).
4. For each prefix in the RA with the **A** (autonomous) flag, the host forms
   an address from prefix + IID and runs DAD on it. With the **L** (on-link)
   flag it also installs a route for the prefix out of that interface.
5. If the RA's router lifetime is non-zero, the host installs a default route
   via the router's **link-local** address.

The result, on a host in this lab:

```
# ip -6 addr show dev eth0
inet6 2001:db8:4:5:0:ff:fe00:400/64 scope global dynamic mngtmpaddr
   valid_lft 86397sec preferred_lft 14397sec
inet6 fe80::ff:fe00:400/64 scope link
# ip -6 route
2001:db8:4:5::/64 dev eth0 proto kernel metric 256 expires 86396sec
fe80::/64 dev eth0 proto kernel metric 256
default via fe80::ff:fe00:100 dev eth0 proto ra metric 1024 expires 1796sec
```

Addresses have two lifetimes. After the preferred lifetime an address is
*deprecated* (still accepted, no longer chosen for new connections); after the
valid lifetime it is removed. Each RA refreshes both.

Nothing authenticates an RA. Any node on the link can send one and become
everybody's default router, or advertise a prefix of its choosing. Managed
switches defend against this with "RA guard"; a Linux host's only local
control is whether it listens: `accept_ra` is 0 (never), 1 (only while not
forwarding, the default) or 2 (always).

**Extension headers.** The IPv6 header is a fixed 40 bytes with no options.
Anything optional goes into extension headers chained through the **Next
Header** field, which holds the type of whatever follows: 6 TCP, 17 UDP,
58 ICMPv6, or an extension header such as 0 hop-by-hop options, 43 routing,
44 fragment, 60 destination options. Fragmentation uses the 8-byte fragment
header (next header, 13-bit offset in 8-byte units, more-fragments bit, 32-bit
identification), and only the **source** may fragment: every link must carry
1280 bytes, and a router that cannot forward a packet returns ICMPv6 "packet
too big" (type 2). Long or oddly ordered header chains are a standing way to
hide a transport header from a filter that does not walk the whole chain.

## In the kernel and in C

- `net/ipv6/addrconf.c` is address configuration: `addrconf_add_linklocal()`,
  `addrconf_dad_work()` (the DAD state machine), `addrconf_prefix_rcv()` (a
  prefix option arrived), and the interface-identifier generators
  (`addrconf_ifid_eui48()` for Ethernet). Per-interface state is a
  `struct inet6_dev`; each address is a `struct inet6_ifaddr` whose `flags`
  hold `IFA_F_TENTATIVE` `0x40`, `IFA_F_DADFAILED` `0x08`,
  `IFA_F_DEPRECATED` `0x20`, `IFA_F_PERMANENT` `0x80`.
- `net/ipv6/ndisc.c` handles the five messages: `ndisc_rcv()` checks the hop
  limit and dispatches; `ndisc_router_discovery()` processes an RA. The
  neighbour cache is the same `net/core/neighbour.c` as ARP (lab 3.1).
- Turning on `net.ipv6.conf.all.forwarding` makes a node a router: it stops
  accepting RAs (unless `accept_ra` is 2) and joins `ff02::2`.
- In C: `AF_INET6` is 10. `struct sockaddr_in6` is 28 bytes: family, port,
  flow info, a 16-byte `struct in6_addr`, and `sin6_scope_id`, the interface
  index a link-local address needs. `struct ipv6hdr` (`<linux/ipv6.h>`) is the
  40-byte header. On a raw socket for `IPPROTO_ICMPV6` (58) the kernel always
  computes the checksum, because it covers a pseudo-header with addresses the
  program may not know yet.
- The lab's router advertisements come from `lib/netlab/ra.py`: eighty lines
  that build an RA byte by byte and send it on such a socket. Read it next to
  a capture of what it sends.
- In a disassembler: `socket(10, ...)`; 28-byte sockaddr arguments;
  16-byte compares against a constant starting `fe 80` (link-local test) or
  `ff 02` (link-scope multicast); the bytes `ff fe` being written into the
  middle of an 8-byte buffer with an `xor ..., 2` on its first byte is EUI-64
  generation.

## Lab

```
              sw1 (bridge)
      +----------+----------+
      |          |          |
     h1         h2         r1 ---------------- srv
                    2001:db8:4:5::1/64    2001:db8:4:6::10/64
                        (sends RAs)
```

r1 advertises `2001:db8:4:5::/64` every four seconds and whenever a host
solicits. Nobody configured h2: look at what it did on its own. h1 was told
not to listen.

1. On h2, `ip -6 addr show dev eth0` and `ip link show dev eth0`. Derive both
   of its addresses from its MAC by hand.
2. `ip -6 route` on h2. Where does the default route point, and what does
   `proto ra` tell you?
3. Watch it happen: `tcpdump -l -n -v -i eth0 icmp6` on h2. Read one RA in full:
   hop limit, flags, lifetimes, the prefix option and its flags.
4. **Checked task.** h1 has only a link-local address. Find out why
   (`sysctl -a 2>/dev/null | grep 'ipv6.conf.eth0'` narrows it down), fix it,
   and wait for the next RA. h1 must end up with a SLAAC address, a default
   route, and be able to ping srv.
5. **Checked task.** h2's addresses give away its MAC. Make h2 generate its
   interface identifiers without it, and get rid of the addresses it already
   has: no address on h2's eth0, link-local or global, may be derived from
   the MAC. Taking a link down removes its IPv6 addresses, and bringing it up
   starts autoconfiguration again from step 1 of the list above; capture it.
6. Duplicate address detection: add h1's global address to h2
   (`ip addr add <h1's address>/64 dev eth0`), look at the flags on it, and
   capture the NS and the NA that settled the matter. Delete it again.
7. `ping -c 1 -s 2000 2001:db8:4:6::10` from h1 with tcpdump running. Find
   the fragment header and its Next Header value. Which node did the
   fragmenting?

Then run `netlab check`.

## Review questions

<details><summary>An embedded device has no IPv6 configuration at all in its firmware. You plug it into a network with an IPv6 router. What IPv6 state does it end up with?</summary>

If the kernel has IPv6 enabled and nothing turned it off: a link-local address
from the moment the link came up, then a global SLAAC address in the
advertised prefix and a default route through the router. It is reachable
from the IPv6 internet on every service bound to all addresses, subject only
to whatever IPv6 firewall rules exist, which on an IPv4-only design is often
none.
</details>

<details><summary>Why is the default route's gateway a link-local address rather than the router's global one?</summary>

The RA is sent from the router's link-local address, and that source address
is what hosts install as next hop. It always exists, needs no prefix to be
assigned, and stays the same if the site is renumbered. A next hop only has to
be reachable on the link.
</details>

<details><summary>What does the hop limit of 255 protect against, and what does it not?</summary>

It stops a node somewhere else on the internet from sending forged neighbour
discovery messages: after crossing any router the hop limit is below 255 and
the message is discarded. It does nothing against a node on the same link,
which can forge RAs and NAs freely.
</details>

<details><summary>You see the address 2a02:1234:5:6:5ee0:c5ff:fe12:3456 in a log. What can you say about the machine?</summary>

`ff:fe` in the middle of the IID means modified EUI-64. Remove it and flip the
universal/local bit of the first byte: the MAC is `5c:e0:c5:12:34:56`. The
first three bytes identify the hardware vendor, and the same IID will show up
on any other network that device joins.
</details>

<details><summary>Why can a router not fragment IPv6 packets, and what follows from that for filtering ICMPv6?</summary>

The design moves fragmentation to the source to keep routers simple and fast.
A router that meets a packet too big for the next link can only drop it and
send "packet too big". If a firewall drops those ICMPv6 messages, senders
never learn the path MTU and large packets vanish silently, so blocking
ICMPv6 wholesale breaks IPv6 in a way that blocking ICMP did not always break
IPv4.
</details>

## Going deeper

- RFC 4291 (addressing), RFC 4861 (neighbour discovery), RFC 4862 (SLAAC),
  RFC 7217 (stable privacy IIDs), RFC 8981 (temporary addresses), RFC 8200
  (the IPv6 header and extension headers), RFC 6105 (RA guard)
- `man 7 ipv6`, `man 8 ip-address`; `Documentation/networking/ip-sysctl.rst`
  for every `net.ipv6.conf.*` knob
- `net/ipv6/addrconf.c`, `net/ipv6/ndisc.c`, `lib/netlab/ra.py`
