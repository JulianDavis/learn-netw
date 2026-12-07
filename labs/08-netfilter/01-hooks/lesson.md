# 8.1 Netfilter hooks and the packet path

## Why this matters

Every Linux firewall, NAT gateway, load balancer and container network is
built on one mechanism: five places in the IP stack where the kernel
stops and asks registered functions what to do with the packet. That is
**netfilter**. `iptables`, `nftables`, connection tracking, NAT and
vendor modules in router firmware are all clients of it.

Almost every firewall rule that "does not work" is a correct rule in the
wrong place: a rule in the input chain for a packet that is being
forwarded, a match on the output interface in a hook where it is not
known yet, a filter on an address that NAT has already rewritten. Once
you know which hooks a packet passes, in which order, and what has
happened to it by then, such rules stop being a mystery, and so does the
ruleset you find in a firmware image.

## Concepts

**Five hooks.** An IPv4 packet takes one of three paths through a host,
and passes these hooks on the way:

```
              +-----------+   routing   +---------+              +-------------+
 from the --->| PREROUTING|--decision-->| FORWARD |------------->| POSTROUTING |---> to the
 network      +-----------+     |       +---------+     ^        +-------------+     network
                                v                       |
                            +-------+              +--------+
                            | INPUT |              | OUTPUT |
                            +-------+              +--------+
                                |                       ^
                                v        routing        |
                          local sockets --decision------+
```

| Path | Hooks, in order |
|---|---|
| forwarded: in one interface, out another | prerouting, forward, postrouting |
| delivered to a local socket | prerouting, input |
| sent by a local socket | output, postrouting |

A packet never passes both input and forward. Which one it is depends on
the routing decision taken after prerouting: is the destination one of my
own addresses or not. That is why rewriting the destination (lab 8.3) has
to happen in prerouting: afterwards the decision is made.

**What is known where.** The input interface is known in prerouting,
input and forward. The output interface is known in forward, output and
postrouting. A rule that matches `oifname` in prerouting can never
match.

**Several functions per hook, in priority order.** Many things register
at the same hook. Each registration has a number, and lower runs first:

| Priority | Name in nft | What sits there |
|---|---|---|
| -300 | `raw` | before connection tracking: exempting packets from it |
| -200 | | connection tracking (lab 8.2) |
| -150 | `mangle` | packet marking |
| -100 | `dstnat` | destination NAT (prerouting, output) |
| 0 | `filter` | filtering |
| 100 | `srcnat` | source NAT (postrouting, input) |

So within one hook a filter rule sees a packet *after* destination NAT
and *before* source NAT.

**Verdicts.** Each function returns a verdict. *Accept* means "I have no
objection": the next function at this hook, and then the later hooks,
still get their say. *Drop* is final: the packet is freed and nothing
after sees it. One drop anywhere wins over any number of accepts.

**Tables, chains, rules.** nftables has you build the structure
yourself:

- a **table** is a container with an address family: `ip`, `ip6`, `inet`
  (both), `arp`, `bridge`, `netdev`;
- a **base chain** is a list of rules registered at one hook with one
  priority, and a **policy** for packets that reach its end;
- a **rule** is a sequence of matches followed by a statement: `accept`,
  `drop`, `counter`, `jump` to a regular chain, and so on.

```
table ip demo {
    chain in {
        type filter hook input priority filter; policy accept;
        ip saddr 10.8.1.2 icmp type echo-request drop
    }
}
```

There are no built-in tables. `iptables` had fixed ones (filter, nat,
mangle, raw) with fixed chains named after the hooks in capitals, which
is where the names INPUT, FORWARD and so on come from. Firmware still
mostly ships iptables rules, and on current systems the `iptables`
command is usually a front end that creates nftables rules.

**Following one packet.** A rule can switch on tracing for a packet
(`meta nftrace set 1`), and `nft monitor trace` then prints every chain
and rule it passes, with the verdicts:

```
trace id 239e17c4 ip tap forward packet: iif "eth0" oif "eth1" ip saddr 10.8.1.2 ip daddr 10.8.2.2 ip ttl 63 ...
trace id 239e17c4 ip tap forward rule counter name "forward" (verdict continue)
trace id 239e17c4 ip tap forward policy accept
```

Counters are the cheaper tool: put `counter` in a rule and see whether
packets get there at all.

**What does not pass these hooks.** ARP (it has a family of its own),
and frames a bridge switches between its ports (lab 8.4). The hooks are
per protocol family: an `ip` table never sees IPv6.

## In the kernel and in C

- The hook numbers are `NF_INET_PRE_ROUTING` (0), `NF_INET_LOCAL_IN`,
  `NF_INET_FORWARD`, `NF_INET_LOCAL_OUT`, `NF_INET_POST_ROUTING` (4), in
  `include/uapi/linux/netfilter.h`. The verdicts are `NF_DROP` 0,
  `NF_ACCEPT` 1, `NF_STOLEN` 2, `NF_QUEUE` 3, `NF_REPEAT` 4.
- The call sites in `net/ipv4/` are easy to find, because each function
  of the path is split in two around its hook:

  | Hook | Called from | Continues in |
  |---|---|---|
  | prerouting | `ip_rcv()` | `ip_rcv_finish()`, which does the route lookup |
  | input | `ip_local_deliver()` | `ip_local_deliver_finish()` |
  | forward | `ip_forward()` | `ip_forward_finish()` |
  | output | `__ip_local_out()` | `dst_output()` |
  | postrouting | `ip_output()` | `ip_finish_output()` |

  The macro is `NF_HOOK(pf, hook, net, sk, skb, in, out, okfn)`: run the
  functions registered at `hook`, and if all accept, call `okfn`.
- `nf_hook_slow()` walks the array of registered entries
  (`struct nf_hook_entries`), sorted by priority, until one returns
  something other than accept.
- A hook function is registered with `nf_register_net_hook()` and a

  ```c
  struct nf_hook_ops {
      nf_hookfn *hook;        /* unsigned int fn(void *priv, struct sk_buff *skb,
                                                 const struct nf_hook_state *state) */
      u8  pf;                 /* NFPROTO_IPV4, NFPROTO_IPV6, NFPROTO_BRIDGE, ... */
      unsigned int hooknum;   /* NF_INET_... */
      int priority;           /* NF_IP_PRI_FILTER = 0, ... */
  };
  ```

  The priorities are `enum nf_ip_hook_priorities`:
  `NF_IP_PRI_RAW` -300, `NF_IP_PRI_CONNTRACK` -200, `NF_IP_PRI_MANGLE`
  -150, `NF_IP_PRI_NAT_DST` -100, `NF_IP_PRI_FILTER` 0,
  `NF_IP_PRI_NAT_SRC` 100.
- For an nftables base chain the registered function ends in
  `nft_do_chain()`, an interpreter: each rule is a list of expressions
  (`struct nft_expr`: payload load, compare, counter, verdict) operating
  on a few registers. The `nft` tool compiles the text you write into
  those expressions and sends them over netlink (`NETLINK_NETFILTER`).
  `nft --debug=netlink` shows the compiled form.
- For a locally generated packet the route is chosen before the output
  hook. If a rule there changes something routing depends on (a mark, the
  destination), the packet is routed again (`ip_route_me_harder()`).
- In a disassembler: a vendor kernel module that calls
  `nf_register_net_hook()` (older kernels: `nf_register_hook()`) is
  inserting itself into the packet path, and the `nf_hook_ops` it passes
  tells you where: read `pf`, `hooknum` and `priority` from the
  initialiser. Acceleration engines, parental controls, "QoS" and DPI
  modules in router firmware all do this, usually at priorities that put
  them ahead of or behind the firewall on purpose. The function's return
  values 0 and 1 are drop and accept.

## Lab

```
 h1 10.8.1.2 ---- 10.8.1.1 r1 10.8.2.1 ---- 10.8.2.2 h2
```

All three nodes run a TCP service on port 8080 that greets with its
node's name. r1 has a table `ip tap` with a counter at each of the five
hooks. `netlab status` prints the commands for reading and resetting the
counters and for probing a service.

1. Reset the counters, send one ping from h1 to h2, list the counters.
   Which hooks counted, and how many packets each? Repeat for a ping from
   h1 to r1's own address, and for a ping from r1 to h2. Draw each of the
   three paths.
2. Read `nft list ruleset` on r1: the table, its five base chains, their
   priorities.
3. Trace a packet. Add a table of your own with a prerouting chain at a
   priority before -350 and a rule that sets `meta nftrace set 1` for
   echo requests; run `nft monitor trace` on r1 and ping from h1 to h2.
   Which interface fields does the trace show in prerouting, and which in
   forward? What has happened to the TTL in between?
4. **Checked task.** h1 must get no answer when it pings r1 (either
   address of r1), while h2 still can and while h1 can still ping h2
   through r1.
5. **Checked task.** r1 itself must not be able to open a TCP connection
   to h2's port 8080. r1 may still ping h2, and h1 may still connect to
   r1.
6. **Checked task.** h1 must not be able to open a connection to h2's
   port 8080 through r1, while h2 can still open one to h1's port 8080.
   Think about which packets of h2's connection travel from h1 to h2.
7. For each of your three rules, try it in a "wrong" hook first and
   explain with the counters why it does nothing there.
8. Leave the `tap` table as it is.

Then run `netlab check`.

## Review questions

<details><summary>A rule in the input chain drops TCP port 23. The device is a router, and hosts behind it are still reachable on port 23 from outside. Why?</summary>

The input hook is only on the path of packets addressed to the router
itself. Packets to hosts behind it take prerouting, forward, postrouting
and never see the input chain. Protecting the hosts needs a rule in the
forward chain. This is the most common misreading of a firewall
configuration: "input" does not mean "incoming from the network", it
means "for this machine".
</details>

<details><summary>Why can a rule in prerouting not match on the output interface, and why can a rule in the output hook match on it although the packet has not been transmitted?</summary>

In prerouting the routing lookup has not happened yet, so nobody knows
where the packet will go, or whether it leaves at all. For a locally
generated packet the order is the other way round: the socket's route is
looked up first, which fixes the output interface, and only then is the
output hook called. The input interface, in turn, does not exist for a
locally generated packet.
</details>

<details><summary>Two base chains are registered at the forward hook. One accepts a packet, the other drops it. What happens, and does the order matter?</summary>

The packet is dropped. Accept only ends the evaluation of that chain; the
packet then goes to the next chain at the hook, in priority order, and
each can still drop it. Drop ends everything. The order only decides
whether the accepting chain gets to run (and count the packet) before
the dropping one does. A second firewall tool that adds its own tables
can therefore never re-allow what another one drops.
</details>

<details><summary>You see a filter rule that matches the public address of a port forward, in the forward chain, and it never matches. Why?</summary>

Destination NAT sits in prerouting at priority -100. By the time the
packet reaches the forward hook its destination is already the internal
address and port. Filter rules after NAT must be written in terms of the
rewritten packet (or of the connection: `ct status dnat`, or the original
destination with `ct original daddr`).
</details>

<details><summary>How do you find out where on its path a packet is lost in a ruleset you did not write?</summary>

Mark it for tracing as early as possible (a chain at prerouting or output
with a priority below everything else, `meta nftrace set 1` on a match
narrow enough to catch only your test packet) and watch `nft monitor
trace`: the last line for the packet names the chain and rule or policy
that gave the final verdict. If the trace shows it accepted in
postrouting, the loss is not in netfilter. Counters on rules are the
quick version when you already suspect a place.
</details>

## Going deeper

- `man 8 nft`: address families, "CHAINS" (hooks and priority names),
  `monitor trace`
- The nftables wiki: "Netfilter hooks" (the diagram with all families and
  priorities, including the `netdev` ingress hook that runs before
  prerouting)
- `include/uapi/linux/netfilter.h`, `include/uapi/linux/netfilter_ipv4.h`
  (the priorities), `net/netfilter/core.c` (`nf_hook_slow`),
  `net/netfilter/nf_tables_core.c` (`nft_do_chain`)
- `iptables-translate` and `iptables-restore-translate`: turn the
  iptables rules found in firmware into nftables syntax
- `nft --debug=netlink add rule ...`: the expressions a rule compiles to
