# 8.4 Filtering on a bridge

## Why this matters

A home router is a switch and a router in one box. So is a hypervisor, a
container host, and most embedded gateways: several ports bridged
together as "the LAN", plus routing to somewhere else. Lab 8.1 said that
frames a bridge switches between its ports never reach the IP hooks,
because they are never routed.

That is true until one kernel module is loaded, and then it is not: every
bridged IPv4 frame is run through the IP firewall as well. The module is
loaded on a very large number of machines, usually by a container
runtime, without the administrator ever asking for it. The result is a
classic: two machines on the same switch stop talking, the switch
configuration is fine, routing is not involved, and the cause is a
*router* firewall rule that should never have seen the frame. This lab
puts you in that situation, and then turns the mechanism to use.

## Concepts

**Two layers, two sets of hooks.** A frame arriving on a bridge port is
handled by the bridge code (module 2). The bridge has hooks of its own,
with the same five names as the IP hooks but belonging to the `bridge`
family:

```
 port in --> [bridge prerouting] --> forwarding decision (FDB)
                                        |-- to another port --> [bridge forward] --> [bridge postrouting] --> port out
                                        `-- to the bridge itself --> [bridge input] --> up to the IP stack
```

Only frames addressed to the bridge's own MAC address (or broadcast) go
"up" and become IP packets on the bridge device `br0`. Those then pass
the IP hooks normally, with `br0` as their input interface. A frame from
h1 to h2 goes port to port and is finished at layer 2.

**Filtering frames properly: the bridge family.** nftables can hook into
the bridge layer directly:

```
table bridge lan {
    chain forward {
        type filter hook forward priority 0; policy accept;
        ether type ip ip saddr 10.8.4.30 ip daddr 10.8.4.0/24 drop
    }
}
```

Rules there can match Ethernet fields, the bridge port a frame came in on
(`iifname "p3"`), and the IP and transport headers inside. Since kernel
5.3 they can also use connection tracking. The older tool for the same
hooks is `ebtables`.

**`br_netfilter`: IP rules applied to bridged frames.** Before the bridge
family could look inside packets or track connections, there was a
shortcut. The module `br_netfilter` attaches itself to the bridge hooks
and, for each IPv4 frame passing through, calls the *IP* hooks as if the
packet were being routed: prerouting, then forward, then postrouting.
The existing `iptables` rules, with all their matches and with
conntrack, thereby apply to switched traffic.

| sysctl (per network namespace) | Default | Bridged frames are passed to |
|---|---|---|
| `net.bridge.bridge-nf-call-iptables` | 1 | the IPv4 hooks (iptables and `ip`/`inet` nftables tables) |
| `net.bridge.bridge-nf-call-ip6tables` | 1 | the IPv6 hooks |
| `net.bridge.bridge-nf-call-arptables` | 1 | the ARP hooks |

The sysctls only exist while the module is loaded, and they default to
on. So loading the module changes the meaning of every forward chain on
the machine: a `policy drop` that was written for routed traffic now also
applies to frames between two ports of the same bridge.

In those IP hooks the packet's input and output interface are both the
*bridge* (`br0`), not the ports. That gives the usual repair, and the
handle for filtering:

```
iifname "br0" oifname "br0" accept        # traffic switched within the LAN
```

**Who loads it.** Docker and Kubernetes need it: their port publishing
and service addresses are iptables NAT rules, and those must also apply
to traffic between containers on the same bridge. So they load
`br_netfilter` and insist on `bridge-nf-call-iptables=1`. Any other
bridge on the same host (the one for virtual machines, say) is affected
too.

**ARP is not affected** by IP rules either way: it is not IP. So in the
broken state the neighbour table fills in correctly and ping still
fails, which is a strong hint that the problem is above layer 2 but
below routing.

**Choosing.** If nothing on the machine needs IP rules on bridged
traffic, turn the sysctl off (or do not load the module) and filter in
the bridge family where filtering is wanted. If something does need it,
write the forward chain knowing that it sees both kinds of traffic.
Mixing the two without knowing is what produces the fault.

**Filtering between ports is what makes a "guest" or "IoT" network.** A
device on the LAN that may be reached but may not start conversations
with other LAN hosts needs a stateful rule between two ports of one
switch. Either mechanism can express it: accept established, drop new
from that device to the LAN. Routed traffic from the device to the
outside is a different path and a different rule.

## In the kernel and in C

- The bridge's hook call sites are in `net/bridge/`: `br_handle_frame()`
  → `NF_HOOK(NFPROTO_BRIDGE, NF_BR_PRE_ROUTING, ...)` →
  `br_handle_frame_finish()`; `__br_forward()` → `NF_BR_FORWARD` →
  `br_forward_finish()` → `NF_BR_POST_ROUTING` → `br_dev_queue_push_xmit()`;
  `br_pass_frame_up()` → `NF_BR_LOCAL_IN`.
- `net/bridge/br_netfilter_hooks.c` registers `struct nf_hook_ops` at
  those bridge hooks: `br_nf_pre_routing()`, `br_nf_forward()`,
  `br_nf_post_routing()`. Each checks the per-namespace switch
  (`brnf_call_iptables` and friends) and, for IPv4, re-enters the stack
  with `NF_HOOK(NFPROTO_IPV4, NF_INET_PRE_ROUTING / FORWARD /
  POST_ROUTING, ...)`, passing the bridge device as `in` and `out`
  (`brnf_get_logical_dev()`). The real ports are kept in
  `struct nf_bridge_info`, attached to the skb, which is what iptables'
  `-m physdev` match reads.
- Because the IP prerouting hook runs, destination NAT can apply to a
  bridged frame. `br_nf_pre_routing_finish()` then checks whether the
  destination changed and, if so, routes the packet instead of bridging
  it. This is how a container's published port works for a neighbour on
  the same bridge.
- Connection tracking for the bridge family itself is
  `net/bridge/netfilter/nf_conntrack_bridge.c`.
- The sysctls live under `/proc/sys/net/bridge/`. Since kernel 5.3 they
  are per network namespace, and a new namespace starts with the
  defaults (all on), whatever the root namespace says.
- `lsmod | grep br_netfilter` answers "is it loaded"; `nft list ruleset`
  shows every family at once; `nft monitor trace` on a traced packet
  shows `iif "br0" oif "br0"` in an `ip` chain for a bridged frame, which
  is the proof that it got there through this module.
- In firmware: look for `br_netfilter` (or, in old kernels, the
  `CONFIG_BRIDGE_NETFILTER` code built into the bridge) and for a line
  writing `bridge-nf-call-iptables` in an init script. Vendors turn it
  on to make "LAN isolation", parental control and traffic accounting
  work on switched traffic, and off for throughput, since it roughly
  doubles the work per bridged packet. `ebtables` rules, where present,
  are in the `broute`, `nat` and `filter` tables of the bridge family;
  `ebtables -t broute` is how some devices pull selected frames out of
  the bridge to route them.

## Lab

```
 h1  .11 ---- p1 +------------- fw -------------+
 h2  .12 ---- p2 |  br0 10.8.4.1/24      wan    |---- ext 198.51.100.9
 cam .30 ---- p3 +---------------- 198.51.100.1 +
```

fw is switch and router in one. Its owner installed a small router
firewall: forward policy drop, LAN to WAN allowed, answers allowed. Every
host runs a TCP service on port 8080. Since a recent change (a module was
loaded), hosts on the LAN cannot reach each other.

1. From h1, ping h2 and ext. Which works? Look at h1's neighbour table:
   did ARP for h2 succeed?
2. Capture on fw's ports p1 and p2 during a ping from h1 to h2. The
   request arrives on p1. Does it leave on p2? Check the bridge:
   `bridge fdb show`, `bridge link`. Is anything wrong at layer 2?
3. Read fw's ruleset. None of its rules mentions p1, p2 or bridging. Add
   `counter` to the chain's rules, or trace a ping (`meta nftrace set 1`
   and `nft monitor trace`): which chain gives the final verdict for a
   frame from h1 to h2, and which interfaces does it name?
4. Find the cause: `lsmod | grep br_netfilter`, and `sysctl net.bridge`
   on fw.
5. **Checked task.** Make the LAN hosts reach each other again. ext must
   still not be able to reach the inside, and the inside must still reach
   ext. There are two sound ways; pick one and be able to explain the
   other.
6. **Checked task.** cam is a camera. h1 and h2 must be able to ping and
   connect to it, but cam must not be able to start anything towards
   them: no ping, no connection. cam must still reach ext. This is a
   stateful filter between ports of one switch. With the sysctl on, write
   it in fw's `ip` forward chain. With the sysctl off, write it in a
   `bridge` table (your kernel must have the bridge family).
7. Whichever way you chose: how does cam's traffic to ext travel, and why
   does your LAN rule not affect it?

Then run `netlab check`.

## Review questions

<details><summary>Two virtual machines on the same host bridge can no longer reach each other after Docker was installed on the host. ARP works. What happened?</summary>

Docker loaded `br_netfilter`, which makes bridged IPv4 frames pass the IP
forward hook, and Docker also sets the forward chain's policy to drop,
accepting only what it knows about. Frames between the two VMs are now
evaluated by that chain, match none of Docker's rules, and are dropped.
ARP is not IP and is untouched. Fix: accept traffic that enters and
leaves by the VM bridge in the forward chain (Docker provides the
`DOCKER-USER` chain for such rules), or switch
`bridge-nf-call-iptables` off if nothing needs it, which Docker does.
</details>

<details><summary>In the ip forward chain, a bridged frame from port p1 to port p2 of br0 has which input and output interface? How would you match the ports?</summary>

Both are `br0`: `br_netfilter` passes the bridge device as the logical
interface, so that rules written for routed traffic through the bridge
keep their meaning. The ports are remembered separately. iptables can
match them with `-m physdev --physdev-in p1`; in nftables the natural
place to match a port is the bridge family, where `iifname` *is* the
port. In an `ip` chain you are left with addresses.
</details>

<details><summary>A camera on the LAN must not start connections to other LAN hosts, yet must stay reachable from them and keep its Internet access. Why are an address-based drop in the router's forward chain and nothing else not enough on a normal router?</summary>

Without `br_netfilter`, traffic between the camera and other LAN hosts is
switched, never routed, and no IP chain sees it: the rule would only
ever match routed packets, and those go to the Internet. The filter has
to sit where LAN-to-LAN frames pass: in the bridge family's forward hook,
or in the IP forward hook with `br_netfilter` active, or the camera has
to be moved to its own VLAN and subnet so that the traffic *is* routed.
The last is what "guest network" features usually do.
</details>

<details><summary>What does turning off bridge-nf-call-iptables break on a container host?</summary>

Anything that relies on IP-layer rules applying between endpoints on the
same bridge. The usual casualty is service addressing: a container
connects to a virtual service address that a DNAT rule should rewrite to
another container on the same bridge. The request is routed and NATed,
but the answer goes back directly, bridged, without passing the IP hooks,
so it is never un-NATed and the client rejects it. It is the hairpin
problem of lab 8.3 at layer 2.
</details>

<details><summary>Why does this fault show up as "ARP works, ping does not, and both hosts are on the same switch"?</summary>

ARP frames are not IPv4, so the IP hooks are not called for them (the
`arp` family would be, if it had rules). The neighbour table is
therefore complete and correct. The echo request is IPv4, is passed to
the forward chain by `br_netfilter`, and dropped by its policy. Nothing
is wrong with the switch, the addresses or the routes, which is exactly
the combination that sends people looking in the wrong place.
</details>

## Going deeper

- `man 8 nft`: the `bridge` family, `meta ibrname` / `obrname`, `ether`
  matches; `man 8 ebtables`
- The ebtables/iptables interaction document on netfilter.org ("ebtables
  /iptables interaction on a Linux-based bridge"): the full path of a
  frame with `br_netfilter` active, including the NAT cases
- `net/bridge/br_netfilter_hooks.c`, `net/bridge/br_input.c`,
  `net/bridge/br_forward.c`
- `Documentation/networking/bridge.rst`
- Bridge port isolation (`bridge link set dev p3 isolated on`): the
  stateless, per-port way to keep two ports from talking, as used for
  "client isolation"
- Private VLANs and the 802.1Q approach to the same goal (lab 2.3)
