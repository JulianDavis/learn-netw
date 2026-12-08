# 12.4 Full tunnel, split tunnel, and what leaks past a VPN

## Why this matters

"Connected to the VPN" says that a tunnel exists. It says nothing
about which packets use it. That is decided by the routing table, the
policy rules, the resolver configuration and the firewall of the
client, and each of them can send traffic around the tunnel while the
VPN client shows a green icon:

- a default route that still points at the local router for some
  destinations, or for a whole address family;
- name lookups that go to the resolver the local network handed out;
- the seconds, or hours, during which the tunnel interface is down
  and the old default route quietly takes over.

These are the **leaks** that VPN audits look for, and finding them is
routing and netfilter work, not cryptography. The same mechanisms
matter in the other direction on embedded devices: a gateway whose
management traffic is supposed to use a tunnel, and does so except
for DNS and NTP, is an ordinary finding.

This lab takes a working split tunnel and turns it into a full tunnel
the way `wg-quick` does, by hand, then closes three leaks.

## Concepts

**Split and full tunnel.** In a *split tunnel*, only chosen prefixes
(the company's networks) are routed into the VPN; everything else
leaves directly. In a *full tunnel*, the default route goes into the
VPN and the VPN server forwards (and usually translates) the client's
traffic to the internet. Split is cheaper and keeps the local network
usable; full hides all traffic from the local network and makes the
client appear at the server's address.

"Hides" needs care. A full tunnel moves the observer: the local
router and its ISP now see one encrypted flow, and the VPN operator
sees everything the local router used to see. Trust is relocated, not
removed.

**The loop.** A full tunnel has one inherent problem. The VPN's own
encrypted packets are ordinary UDP datagrams to the server's public
address. With a default route into the tunnel, they are routed into
the tunnel too:

```
 packet -> wg0 -> encrypt -> UDP to 198.51.100.1 -> route lookup -> wg0 -> encrypt -> ...
```

Something has to exempt the tunnel's own packets. Three ways, in
order of sophistication:

1. *A host route for the endpoint* via the local router: `ip route add
   198.51.100.1 via 192.168.7.1`. Simple, and wrong as soon as the
   laptop moves to a network with another router, or the endpoint is
   a name with several addresses.
2. *Two half-default routes*, `0.0.0.0/1` and `128.0.0.0/1` into the
   tunnel. They are more specific than the default route and win
   without replacing it, so nothing has to be restored afterwards
   (OpenVPN's `redirect-gateway def1`). The endpoint still needs its
   exception.
3. *A mark and policy routing* (lab 5.3). WireGuard is told to put a
   firewall mark on every packet it sends itself. The default route
   into the tunnel goes into a routing table of its own, and a rule
   sends every packet there *except* marked ones:

   ```
   wg set wg0 fwmark 51820
   ip route add default dev wg0 table 51820
   ip rule add not fwmark 51820 table 51820
   ip rule add table main suppress_prefixlength 0
   ```

   Unmarked packets take the tunnel; WireGuard's own, marked, skip
   that rule and use the main table as if no VPN existed, wherever the
   laptop currently is. This is what `wg-quick` does when AllowedIPs
   contains a default route.

**The second rule** keeps the local network local. Rules are tried in
priority order, and the rule added last gets the higher priority, so
the lookup first consults the main table, with a twist:
`suppress_prefixlength 0` discards a result whose prefix length is 0,
that is, the default route. The main table's specific routes (the
connected route for the LAN, anything an administrator added) still
win; only its default route is ignored, and the lookup moves on to
the next rule and table 51820. Without this rule the printer next to
the laptop would be looked for at the far end of the VPN.

**AllowedIPs is not a route.** Setting `allowed-ips 0.0.0.0/0` on the
peer only tells WireGuard that this peer may be sent anything and may
send anything. The kernel's routing is untouched until you add
routes. `wg-quick` does both from one line of configuration, which is
where the confusion comes from.

**Leak 1: DNS.** The resolver's address came from the local network
(DHCP) and is usually the local router itself: an on-link address,
which the full tunnel deliberately leaves reachable. So every name
the laptop looks up is still sent, in clear text, to the home router
and its upstream resolver, although the connections that follow are
tunnelled. Hiding the addresses of the web servers you visit while
announcing their names achieves little. There is a functional side
too: internal names exist only on the company's resolver. The cure
is to use a resolver that is reached through the tunnel, and to make
sure nothing switches it back.

**Leak 2: IPv6.** A tunnel that carries only IPv4 leaves IPv6 exactly
as it was. If the local network provides IPv6 and a site has both
kinds of address, the client's address selection prefers IPv6, and
the connection goes out directly, never touching the VPN. Either the
VPN carries IPv6 as well (an address and `::/0` in AllowedIPs, and a
server that forwards it), or IPv6 has to be stopped from leaving.

**Leak 3: the tunnel goes away.** When an interface goes down, the
kernel removes every route through it. The table that held the
tunnel's default route is then empty, the lookup falls through to the
main table and its default route, and traffic flows again, in the
clear, from the laptop's real address. Applications notice nothing
except new connections. A **kill switch** is a firewall rule set that
makes "not through the tunnel" impossible instead of merely unlikely:
on the way out, a packet must be leaving through the tunnel, or be
the tunnel's own encrypted traffic, or be for the local network;
anything else is refused.

## In the kernel and in C

- Policy rules are `struct fib_rule` (`net/core/fib_rules.c`,
  `net/ipv4/fib_rules.c`). `not` is the flag `FIB_RULE_INVERT`; the
  mark is `FRA_FWMARK`; `suppress_prefixlength` is the attribute
  `FRA_SUPPRESS_PREFIXLEN`, applied by `fib4_rule_suppress()` after a
  table lookup has succeeded: if the matching route's prefix length is
  not greater than the value, the result is thrown away and the walk
  over the rules continues. `ip rule` shows the pair as

  ```
  32764:  from all lookup main suppress_prefixlength 0
  32765:  not from all fwmark 0xca6c lookup 51820
  ```

  (51820 is 0xca6c.) `ip route get 203.0.113.80` answers with `dev wg0
  table 51820`; `ip route get 203.0.113.80 mark 51820` shows the path
  WireGuard's own packets take.
- The mark on WireGuard's packets is the device attribute
  `WGDEVICE_A_FWMARK`. `send4()` in `drivers/net/wireguard/socket.c`
  puts it into the flow key (`flowi4_mark`) of the route lookup for
  the endpoint and into the packet's `skb->mark`, where the firewall
  can match it (`meta mark`).
- A user-space VPN does the same with a socket option on its UDP
  socket: `setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark))`,
  which needs `CAP_NET_ADMIN` (`SO_MARK` is 36 on x86 and ARM). The
  alternative is `SO_BINDTODEVICE` to the physical interface. In a
  VPN client binary, one of these two calls next to the socket that
  talks to the server is the loop avoidance; a client that has
  neither relies on a host route for the server.
- Routes die with the link: on `NETDEV_DOWN` the FIB code
  (`fib_netdev_event()`, `fib_disable_ip()`) removes the routes that
  use the device. Bringing the interface up again restores only what
  the kernel itself creates (connected routes); the default route in
  table 51820 has to be added again by whoever manages the tunnel.
- The kill switch belongs in the **output** hook: it is about packets
  the machine's own programs send (lab 8.1). A table of family `inet`
  sees IPv4 and IPv6 with one rule set. `reject` instead of `drop`
  makes the failure immediate for local programs: a `connect()` fails
  at once, and `ping` reports `sendmsg: Operation not permitted`,
  where `drop` would leave every program waiting for its timeout.
- Reverse-path filtering (lab 5.4) and the mark do not get along. In
  strict mode the kernel checks an incoming packet's source address
  by a route lookup *without* the mark, finds that the VPN server's
  address would be reached through wg0, and drops the server's
  packets arriving on eth0 (`TcpExtIPReversePathFilter` counts them).
  `wg-quick` therefore sets `net.ipv4.conf.all.src_valid_mark=1`,
  which makes that lookup use the packet's mark, and adds firewall
  rules that store the mark in the conntrack entry on the way out and
  restore it on packets coming back, so that the replies carry it.
  Both parts are needed. In this lab `rp_filter` is 0, so you will
  only see this if you switch it on (step 9).
- Name resolution is not a kernel matter: a program's resolver reads
  `/etc/resolv.conf` and sends UDP to the first `nameserver`. In this
  lab c's file is `/etc/netns/c/resolv.conf` on the VM, which `ip
  netns exec` mounts over `/etc/resolv.conf` for commands run in the
  namespace. On a real system the file is rewritten by DHCP clients,
  NetworkManager or systemd-resolved, and a VPN has to cooperate with
  whichever it is (`wg-quick`'s `DNS =` line calls `resolvconf`).

## Lab

```
 c 192.168.7.2 -- 192.168.7.1 gw 192.0.2.2 -- inet --+-- 198.51.100.1 vpn -- corp 10.12.41.2
   2001:db8:7::2                                     +-- web 203.0.113.80, 2001:db8:80::80
```

c is a laptop at home. gw is the home router: it translates addresses
and runs the resolver c uses. c has a working WireGuard split tunnel
to the company (wg0, 10.12.40.2): only 10.12.x.x goes through it. The
company's resolver is 10.12.41.53. web answers every TCP connection
with one line saying which address it sees the client coming from.
Everything you change is on c. `netlab status` prints the commands
for the two tools:

```
netlab sh c python3 lib/netlab/probe.py tcp 203.0.113.80 80
netlab sh c python3 lib/netlab/dns.py query intranet.corp.example
```

1. Take stock. Ask web who you are, over IPv4 and over IPv6
   (`2001:db8:80::80`). Look up `intranet.corp.example` and
   `www.example.net`. Probe the intranet server, 10.12.41.2 port 80.
   Leave `tcpdump -lni eth0` running on gw: that is what the home
   router sees, now and for the rest of the lab.
2. Allow everything through the peer: `wg set wg0 peer <key>
   allowed-ips 0.0.0.0/0`. Compare `ip route` before and after, and
   ask web again.
3. The obvious next step: `ip route add default dev wg0`. Read the
   error. Then force it: `ip route replace default dev wg0`. Ping
   203.0.113.80 once and look at three things: gw's capture, `ip
   route get 198.51.100.1`, and the `transfer` line of `wg show`
   before and after. Where did the bytes go? Put the default route
   back (`ip route replace default via 192.168.7.1`).
4. The simple fix: a host route for the endpoint via 192.168.7.1,
   then `0.0.0.0/1` and `128.0.0.0/1` into wg0. Ask web who you are.
   Remove all three routes again.
5. The `wg-quick` way: the four commands from Concepts. Read `ip
   rule`, then predict and check `ip route get` for 203.0.113.80,
   for the same with `mark 51820`, for 192.168.7.1 and for
   10.12.41.2. The split tunnel's route for 10.12.41.0/24 is now
   redundant; delete it. Then delete each of the two rules in turn,
   test (web, and `ping 192.168.7.1`), and put it back, to see what
   each is for.
6. DNS. Look up `www.example.net` and watch gw's capture. The tunnel
   is "full" and the home router still knows the name. Point c at
   the company's resolver (edit `/etc/netns/c/resolv.conf` on the VM,
   outside the namespace), and look up both names again.
7. IPv6. Ask web who you are over IPv6 again. Nothing you did so far
   changed the answer. The VPN in this lab has no IPv6, so the choice
   is to stop it. Decide where (a firewall rule is the robust place;
   it is part of the next step).
8. The kill switch. First see the problem: `ip link set wg0 down`,
   ask web who you are, and look at `ip route show table 51820`.
   Bring wg0 up again and restore the route (`ip route add default
   dev wg0 table 51820`). Now write an nftables table of family
   `inet` with a chain in the output hook that accepts what leaves
   through `lo` or `wg0`, what carries WireGuard's mark, and what is
   addressed to the LAN (but think about DNS queries to the home
   router), and rejects the rest. Check each of these afterwards: web
   over IPv4 still answers with the VPN's address; `ping 192.168.7.1`
   works; IPv6 to web fails at once; and with wg0 down, a probe and a
   ping fail immediately while gw's capture stays empty. What would
   happen to the tunnel itself if you forgot the rule for the mark?
9. Optional: `sysctl -w net.ipv4.conf.all.rp_filter=1` on c. The
   tunnel stops working. Find the counter that says why (`nstat -az |
   grep -i filter`), explain which packet is dropped, and set it back
   to 0.

Then run `netlab check`. It takes wg0 down for a moment itself, and
puts back the routes through wg0 that it found.

## Review questions

<details><summary>After step 3's `ip route replace default dev wg0`, nothing appears on the home LAN and the tunnel's sent counter jumps by kilobytes for one ping. What is happening?</summary>

The echo request is routed into wg0 and encrypted. The result is a
UDP datagram for 198.51.100.1, and the route for that address is now
also the default route into wg0, so WireGuard receives its own output
as a new packet to send, encrypts it again, and so on: each pass
counts as bytes sent on wg0 and makes the packet larger, and nothing
ever reaches eth0. `ip route get 198.51.100.1` shows the cause in one
line. The endpoint's address must be routed outside the tunnel,
either by a more specific route or by exempting WireGuard's packets
with a mark.
</details>

<details><summary>Why is the fwmark method better than a host route for the endpoint?</summary>

The host route names a gateway, and the gateway belongs to the
network the laptop happens to be on. After a move to another network
the route is wrong or gone and has to be recomputed, at exactly the
moment WireGuard's roaming would otherwise just work; and an endpoint
whose address changes needs the route changed with it. The mark says
"this packet is the tunnel's own" without naming any address or
gateway: marked packets simply use whatever the main table says at
that moment. It also gives the firewall something to match, which the
kill switch needs.
</details>

<details><summary>With the full tunnel working, the laptop's DNS queries are still visible at home. Which rule sends them there, and why does that rule exist?</summary>

The `suppress_prefixlength 0` rule. The resolver's address is
192.168.7.1, which the main table covers with the connected route for
the LAN, a /24: not a default route, so the result stands and the
query leaves on eth0. The rule exists so that the local network stays
reachable, and it cannot tell a printer from a resolver. The fix is
not to remove the rule but to stop using a local resolver, and, in
the kill switch, to refuse port 53 towards the LAN in case something
(a DHCP renewal) puts the old resolver back.
</details>

<details><summary>wg0 is down and there is no kill switch. Walk a packet for 203.0.113.80 through the rules.</summary>

Rule 32764: main table, ignoring the default route: no specific route
matches, so nothing. Rule 32765: the packet is unmarked, so table
51820 is consulted; its only route went away with the interface, so
again nothing. Rule 32766: the main table, without restrictions: the
default route via 192.168.7.1 matches. The packet leaves on eth0 with
source 192.168.7.2, gw translates it, and web sees the home's public
address. No error is reported anywhere. A *blackhole* or
*unreachable* default route with a worse metric in table 51820 would
also stop this for IPv4; a firewall rule covers both families and
does not depend on the table's contents.
</details>

<details><summary>The kill switch accepts packets with the mark. Could a program on the laptop abuse that to get around it?</summary>

Only a privileged one: setting `SO_MARK` requires `CAP_NET_ADMIN`,
and a process with that capability can equally well change the rules
or the routes. For unprivileged programs the mark is something only
WireGuard's packets carry. The rule could be made narrower (UDP to
the endpoint's address and port), at the cost of having to change
with the endpoint.
</details>

<details><summary>In the full tunnel, what can the home router's operator still learn, and who has gained what it lost?</summary>

It sees that the laptop talks WireGuard to 198.51.100.1, when, and
how much, with packet sizes and timing that can say a good deal about
the kind of traffic. It no longer sees destination addresses, names
(once DNS is fixed) or contents. All of that is now visible to the
VPN server and its network instead: the company, here; a commercial
VPN provider, in the consumer case. Whether that is an improvement
depends entirely on which of the two you trust more.
</details>

<details><summary>Why does a dual-stack site bypass an IPv4-only VPN without any misconfiguration of the VPN?</summary>

Because the VPN never said anything about IPv6. The routes, rules
and AllowedIPs you configured are all IPv4; the laptop's IPv6
default route through the home router is untouched and perfectly
valid. A browser that gets both an A and an AAAA record prefers the
IPv6 address when the host has a global IPv6 address, so the
connection is made directly. The leak is a consequence of treating
"the internet" as one address family.
</details>

## Going deeper

- The `wg-quick` script (`/usr/bin/wg-quick`, a few hundred lines of
  bash): `add_default()` is this lab's step 5 plus the conntrack mark
  rules for `rp_filter`; `man 8 wg-quick` has a kill-switch example
  using `PostUp`
- `man 8 ip-rule` (`suppress_prefixlength`, `fwmark`, `not`), and
  `net/ipv4/fib_rules.c`
- Lab 5.3 (policy routing), lab 5.4 (`rp_filter`), lab 8.2 (stateful
  firewall)
- RFC 6724 (default address selection: why IPv6 is preferred) and
  RFC 8305 (Happy Eyeballs)
- RFC 7858 (DNS over TLS) and RFC 8484 (DNS over HTTPS): the other
  answer to the DNS leak, with observers of its own
- systemd-resolved's per-link DNS and routing domains
  (`resolvectl`), for how split DNS is done on a desktop
- Android's `VpnService.protect()` and "always-on VPN / block
  connections without VPN": the same loop exemption and kill switch,
  as an API
