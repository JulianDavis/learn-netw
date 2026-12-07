# 5.2 Longest-prefix match and the routing tables

## Why this matters

A routing table is not read top to bottom, and the order you add routes in
means nothing. One rule picks the winner: the most specific prefix that
contains the destination. Everything a routed network does, from a home
router's default route to a carrier's 900,000-prefix internet table, is that
rule applied to different data. Knowing it lets you read a table and say
where a packet goes, and it is also how traffic is stolen: whoever gets a
more specific route into a table takes that traffic away from the legitimate
route, which is the mechanism behind route hijacks and behind VPN clients
that capture "everything" with two /1 routes. Routes can also be things other
than next hops: a table can discard or refuse traffic, and firmware uses that.

## Concepts

**Longest-prefix match.** A route's prefix `10.52.16.0/20` matches a
destination if their first 20 bits are equal. Several routes may match one
destination. The kernel uses the one with the **longest prefix length**:

```
10.52.0.0/16  via gwa        matches 10.52.20.5   (16 bits)
10.52.16.0/20 via gwb        matches 10.52.20.5   (20 bits)
10.52.20.0/24 via gwc        matches 10.52.20.5   (24 bits)   <- wins
```

A /32 host route beats everything; the default route `0.0.0.0/0` matches
everything and beats nothing. This is what makes it possible to say "all of
10.52 goes this way, except this part, except this part of that part".

To do it by hand: write down the range each prefix covers
(`10.52.16.0/20` is `10.52.16.0` to `10.52.31.255`, lab 4.1), find the ranges
that contain the destination, and take the smallest.

**Metric** breaks ties between routes with the *same* prefix: the lowest
metric wins (`metric 200`; not shown means 0). Metric never competes with
prefix length. A /24 with metric 1000 still beats a /16 with metric 0. Two
routes to the same prefix with different metrics are a primary and a backup:
the backup is used only when the primary is gone, which happens if someone
deletes it or if its interface goes down (the kernel then removes the route,
and does not put it back when the link returns).

**Route types.** A route's result need not be "send it to that next hop":

| Type | Effect on a forwarded packet | A local sender gets |
|---|---|---|
| `unicast` (the default) | forwarded to the next hop | |
| `local` | delivered to this host | |
| `broadcast` | delivered as a broadcast | |
| `blackhole` | dropped, nothing sent back | `EINVAL` |
| `unreachable` | dropped, ICMP host unreachable (3/1) | `EHOSTUNREACH` |
| `prohibit` | dropped, ICMP administratively prohibited (3/13) | `EACCES` |
| `throw` | "not in this table": continue with the next rule (lab 5.3) | |

`ip route add blackhole 10.52.20.128/25` needs no next hop. These routes are
ordinary table entries and take part in longest-prefix match like any other,
so a blackhole for a /25 punches a hole in a /24 around it. They are used to
discard attack traffic cheaply ("null routing"), to stop packets for unused
parts of an address block from following a default route back where they
came from, and by VPN software to make sure traffic fails rather than
leaking out unprotected while a tunnel is down.

**More than one table.** Linux keeps routes in numbered tables. Three exist
from the start:

| Table | Id | Holds |
|---|---|---|
| `local` | 255 | the kernel's own `local` and `broadcast` routes for the node's addresses |
| `main` | 254 | everything `ip route` shows and adds by default |
| `default` | 253 | normally empty |

Which tables are consulted, and in what order, is decided by the **rules**
that `ip rule` lists:

```
0:      from all lookup local
32766:  from all lookup main
32767:  from all lookup default
```

The number is the priority; rules are tried in ascending order, and the
first table that has a matching route decides. Longest-prefix match happens
*inside* one table. So `local` always wins: a packet for one of the node's
own addresses is delivered locally whatever `main` says. Lab 5.3 adds rules
and tables of your own.

A `local` route can cover a whole prefix. `ip route add local 10.52.0.0/16
dev lo` makes a node accept, and answer for, every address in the /16 without
configuring any of them. The three gateways in this lab are built that way.

**Reading a table.**

- `ip route get <address>` runs the lookup and prints the winner.
- `ip route show match <address>` lists every route whose prefix contains
  the address, the candidates the winner was chosen from.
- `ip route show root <prefix>` lists the routes inside a prefix.
- `ip route show table local`, `table all`, `type blackhole` select what is
  listed.

## In the kernel and in C

- The lookup is `fib_lookup()`, which walks the rules (`fib_rules_lookup()`
  when custom rules exist) and calls `fib_table_lookup()` for each table.
  The result is a `struct fib_result`: the prefix and its length, the route
  type, the `struct fib_info` and the chosen next hop.
- Each table is an **LC-trie** (`net/ipv4/fib_trie.c`): a compressed binary
  tree keyed on the destination's bits, where a node can branch on several
  bits at once. `fib_table_lookup()` descends as far as the address matches
  and then backtracks towards shorter prefixes until it finds a usable
  entry. Lookup cost depends on the address length, not on the number of
  routes. `/proc/net/fib_trie` prints the tree, `/proc/net/fib_triestat` its
  shape.
- Under each prefix hangs a list of `struct fib_alias`, sorted by TOS and
  then priority (the metric). The first usable one wins, which is the
  same-prefix tie-break.
- The type is `rtm_type` in the rtnetlink message and `fa_type` in the
  alias: `RTN_UNICAST` 1, `RTN_LOCAL` 2, `RTN_BROADCAST` 3, `RTN_BLACKHOLE`
  6, `RTN_UNREACHABLE` 7, `RTN_PROHIBIT` 8, `RTN_THROW` 9. For the last four
  the lookup returns the error stored in the `fib_props[]` table
  (`-EINVAL`, `-EHOSTUNREACH`, `-EACCES`, `-EAGAIN`). On the forwarding path
  a packet whose lookup failed is handed to `ip_error()`, which maps
  `EHOSTUNREACH` and `EACCES` to their ICMP codes and frees the packet
  silently for `EINVAL`.
- Table names map to numbers in the file `rt_tables`, in
  `/usr/share/iproute2/` or, on older systems, `/etc/iproute2/`. The kernel
  knows only the numbers.
- In a disassembler: small firmware routing code is usually a linear table
  of `{prefix, mask, gateway}` records and a loop that computes
  `(dst & mask) == prefix` for each entry and keeps the match with the
  largest mask, or walks a table pre-sorted by mask length and stops at the
  first hit. A function that tests one bit of the address per iteration and
  follows a left or right pointer is a binary trie. `0xfe` and `0xff`
  (254, 255) as table ids in netlink messages are `main` and `local`.

## Lab

```
                       +--- gwa  10.5.21.2   (replies start with TTL 64)
 h1 ------------- r0 --+--- gwb  10.5.22.2   (TTL 128)
   10.5.2.0/24         +--- gwc  10.5.23.2   (TTL 255)
 .10           .1
```

Each gateway answers pings for every address in `10.52.0.0/16`. You can tell
which one answered from the TTL of the reply as h1 sees it, one less than
the gateway's starting value because r0 forwarded it: 63, 127 or 254. r0
starts with a single route for the block: `10.52.0.0/16 via 10.5.21.2`.

1. On r0, read `ip route`, `ip rule` and `ip route show table local`. From
   h1, ping `10.52.1.1` and `10.52.200.200` and identify who answers.
2. The required policy for `10.52.0.0/16`:

   | Destinations | Treatment |
   |---|---|
   | `10.52.16.0/20` | to gwb |
   | `10.52.20.0/24` | to gwc |
   | `10.52.20.128/25` | discarded silently |
   | `10.52.21.0/24` | refused with an ICMP error from r0 |
   | everything else | to gwa, as now |

   **Before** touching r0, predict who answers (or what happens) for
   `10.52.15.255`, `10.52.16.1`, `10.52.20.127`, `10.52.20.129`, `10.52.21.9`,
   `10.52.22.1`, `10.52.31.254` and `10.52.32.1`.
3. **Checked task.** Install the policy on r0. Verify each prediction twice:
   with `ip route get` on r0, and with a ping from h1.
4. Compare the three ways of saying no. Temporarily add
   `prohibit 10.52.99.0/24` on r0. Ping an address in the blackhole, the
   unreachable and the prohibit route from h1, then from r0 itself, and note
   the message each time. Capture on h1 to see the ICMP codes. (On r0,
   `ping` words `EACCES` as a question about broadcast addresses and
   firewalls; `ip route get` reports each errno plainly.) Delete the
   prohibit route afterwards.
5. **Checked task.** Give `10.52.16.0/20` a backup: a second route for the
   same prefix via gwa that is used only when the route via gwb is gone.
   Prove it works: watch the TTL of replies from `10.52.17.1` while you
   delete the primary route, then put it back.
6. `ip route show match 10.52.20.200` on r0: how many prefixes contain that
   address, and which one wins?
7. Look at `/proc/net/fib_trie` on r0 and find your /25 in it.

Then run `netlab check`.

## Review questions

<details><summary>A VPN client adds 0.0.0.0/1 and 128.0.0.0/1 via the tunnel and leaves the existing default route alone. What does that achieve?</summary>

Between them the two /1 routes cover every address, and each is more specific
than the default route's /0, so all traffic goes into the tunnel without the
client having to delete or remember the original default. When the client
exits and removes its two routes, the old default is still there. The same
trick lets any program that can add routes capture a host's traffic.
</details>

<details><summary>You add 10.0.0.0/8 via A with metric 10 and 10.1.0.0/16 via B with metric 5000. Where does 10.1.2.3 go?</summary>

To B. Prefix length is compared first and the /16 is longer. Metric only
chooses between routes for the identical prefix.
</details>

<details><summary>Why would a router that announces 203.0.113.0/24 to its neighbours install a blackhole route for exactly that prefix?</summary>

It uses only parts of the /24 internally, through more specific routes. A
packet for an unused part would match nothing specific and follow the
router's default route back to the neighbour, who sends it straight back: a
loop until the TTL expires. The blackhole for the whole block catches
whatever the more specific routes do not, and discards it.
</details>

<details><summary>A device must drop traffic to a list of addresses. What does a blackhole route offer over a firewall rule, and what can it not do?</summary>

It is a routing table entry: looked up in the trie at no extra cost however
many there are, with no packet filter involved. But it matches on
destination address only. It cannot select by source, port or protocol, and
it applies to forwarded and locally generated traffic alike.
</details>

<details><summary>ip route shows a perfectly good route for a destination, yet packets for it are delivered to the router itself. Where do you look?</summary>

In table `local`, which is consulted before `main`:
`ip route show table local`. A `local` route covering the destination (an
address on some interface, or a whole prefix added by hand or by a proxy)
wins regardless of what `main` contains. `ip route get` shows the truth.
</details>

## Going deeper

- RFC 1812 section 5.2.4 (the forwarding decision), RFC 4632 (CIDR and
  aggregation), RFC 3882 and RFC 5635 (blackhole routing against attacks)
- `man 8 ip-route` (route types, `show match/root/exact`), `man 8 ip-rule`
- `net/ipv4/fib_trie.c` (the long comment at the top), `net/ipv4/fib_semantics.c`
  (`fib_props`)
- "IPv4 route lookup on Linux" (Vincent Bernat) for a walk through the trie
