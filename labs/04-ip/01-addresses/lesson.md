# 4.1 Addresses, prefixes and the on-link decision

## Why this matters

Every packet a host sends starts with one question: is the destination on a
network I am attached to, or do I hand the packet to a router? The answer comes
from the address and prefix length configured on the interface, and nothing
else. Get the prefix wrong and the host ARPs for machines that are not there, or
sends its neighbours' traffic to the gateway. In firmware you will meet
addresses and masks as 32-bit integers, in two byte orders, combined with `and`,
`or` and `not`; reading that arithmetic fluently is the difference between
knowing a device's network layout and guessing at it.

## Concepts

**An IPv4 address is a 32-bit number.** Dotted-quad notation prints its four
bytes in decimal: `10.4.1.126` is `0x0A04017E`. A **prefix length** says how many
of the leading bits name the network; the rest name a host inside it.
`10.4.1.126/26` means "the first 26 bits are the network".

The older notation for the same thing is the **netmask**: a 32-bit value with
the network bits set. `/26` is `255.255.255.192` (`0xFFFFFFC0`).

**Subnet arithmetic** is three bitwise operations:

| | Formula | For 10.4.1.126/26 |
|---|---|---|
| network address | `addr & mask` | `10.4.1.64` |
| broadcast address | `network \| ~mask` | `10.4.1.127` |
| usable hosts | `2^(32-len) - 2` | 62, from `.65` to `.126` |

Only the last octet matters for a /26, so work in binary there: 126 is
`01 111110`. The top two bits (`01`, worth 64) belong to the network; the
remaining six are the host part. All host bits zero is the network address
(64), all ones is the broadcast address (64 + 63 = 127). Neither is assigned to
a host, hence the "minus 2".

| Prefix | Mask | Addresses | Block size in the last octet |
|---|---|---|---|
| /24 | 255.255.255.0 | 256 | the whole octet |
| /25 | 255.255.255.128 | 128 | 0, 128 |
| /26 | 255.255.255.192 | 64 | 0, 64, 128, 192 |
| /27 | 255.255.255.224 | 32 | multiples of 32 |
| /28 | 255.255.255.240 | 16 | multiples of 16 |
| /29 | 255.255.255.248 | 8 | multiples of 8 |
| /30 | 255.255.255.252 | 4 | multiples of 4: two usable hosts, a point-to-point link |

Prefixes shorter than /24 work the same way one octet to the left: a /20 leaves
4 bits of the third octet to the host, so its blocks are 16 wide there
(`172.19.32.0/20` runs from `172.19.32.0` to `172.19.47.255`). Two special
cases: a `/32` is a single address with no network around it, and a `/31` is a
two-address link with no network or broadcast address (RFC 3021).

**What assigning an address does.** `ip addr add 10.4.1.126/26 dev eth0` makes
the kernel install three routes, which you can see afterwards:

```
# ip route show table local
local 10.4.1.126 dev eth0 proto kernel scope host src 10.4.1.126
broadcast 10.4.1.127 dev eth0 proto kernel scope link src 10.4.1.126
# ip route show
10.4.1.64/26 dev eth0 proto kernel scope link src 10.4.1.126
```

- the `local` route: packets for `.126` are for this host, deliver them up;
- the `broadcast` route: packets for `.127` are broadcasts on eth0;
- the **connected route** in the main table: everything in `10.4.1.64/26` is
  reachable directly out of eth0. It has a device and **no gateway**.

**The on-link decision is a route lookup.** To send to an address the kernel
looks it up in the routing table and takes the most specific match:

- The match has no gateway (`10.4.1.70 dev eth0`): the destination is
  **on-link**. The next hop is the destination itself, and that is the address
  the kernel resolves with ARP.
- The match has a gateway (`10.4.1.200 via 10.4.1.65 dev eth0`): the
  destination is somewhere else. The next hop is the gateway, the kernel ARPs
  for the *gateway*, and the frame goes to the gateway's MAC with the
  destination's IP still in the IP header.
- No match at all: `Network is unreachable`, and nothing is sent.

`ip route get <address>` runs exactly this lookup and prints the result. It is
the first command to reach for when a host cannot reach something.

So "on-link" is not a physical fact. It is whatever the routing table says. Two
consequences:

- Two hosts on the same switch with addresses from different subnets cannot
  talk directly, even though every frame one sends reaches the other. Each
  looks the other up, finds no connected route, and sends to its gateway
  instead (or gives up).
- You can declare any address on-link by hand: `ip route add 192.168.77.3 dev
  eth0` is a route with a device and no gateway, so the kernel will ARP for
  that address on eth0. No address from that subnet is needed. This is how
  point-to-point links, some VPNs and many cloud networks are numbered.

**Broadcast.** `255.255.255.255` is the limited broadcast: this link, never
forwarded. The subnet's own broadcast address (`10.4.1.127`) is the directed
broadcast. Both go out to MAC `ff:ff:ff:ff:ff:ff`. Linux does not answer pings
sent to a broadcast address unless `net.ipv4.icmp_echo_ignore_broadcasts` is
turned off (it is 1 by default), a defence against using a network as a traffic
amplifier.

**Ranges worth recognising on sight:**

| Range | Meaning |
|---|---|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | private (RFC 1918) |
| `127.0.0.0/8` | loopback |
| `169.254.0.0/16` | link-local, self-assigned when DHCP fails |
| `100.64.0.0/10` | carrier-grade NAT |
| `224.0.0.0/4` | multicast |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | reserved for documentation |

## In the kernel and in C

- An interface's IPv4 configuration is a `struct in_device` holding a list of
  `struct in_ifaddr` (`<linux/inetdevice.h>`): `ifa_local`, `ifa_address`
  (the peer, on point-to-point links), `ifa_mask`, `ifa_broadcast`,
  `ifa_prefixlen`, `ifa_scope`. All addresses are `__be32`: network byte
  order.
- `ip addr add` sends an rtnetlink `RTM_NEWADDR` message, handled by
  `inet_rtm_newaddr()` in `net/ipv4/devinet.c`. The three routes are added by
  `fib_add_ifaddr()` in `net/ipv4/fib_frontend.c`.
- Older and embedded code uses ioctls on any `AF_INET` socket with a
  `struct ifreq`: `SIOCSIFADDR` `0x8916`, `SIOCSIFNETMASK` `0x891c`,
  `SIOCSIFBRDADDR` `0x891a` (and the matching getters `0x8915`, `0x891b`,
  `0x8919`). Three of those in a row with the same interface name is a program
  configuring an address the way `ifconfig` does.
- The on-link decision happens on output in `ip_finish_output2()`
  (`net/ipv4/ip_output.c`): it takes the route's next hop, which is the
  gateway if the route has one and the packet's destination otherwise
  (`rt_nexthop()`), and looks that address up in the neighbour table.
- In C the arithmetic is done on `uint32_t` values, and byte order is where
  the bugs are. `inet_pton()` and `struct in_addr` give you network order; on
  a little-endian CPU `10.4.1.126` sits in a register as `0x7E01040A`.
  Bitwise `and`/`or` with a mask in the same order is fine either way, but
  anything arithmetic (counting hosts, adding 1, comparing with `<`) needs
  `ntohl()` first. A mask is built from a prefix length as
  `htonl(~0u << (32 - len))`, with `len == 0` handled separately because a
  32-bit shift by 32 is undefined.
- In a disassembler: a `bswap` (x86) or `rev` (ARM) next to an `and` is
  address-and-mask arithmetic in host order; `shl`/`not` building a constant
  from a small integer is a prefix length becoming a mask; immediates such as
  `0xFFFFFF00` or `0x00FFFFFF` are /24 masks in one byte order or the other.

## Lab

```
                 sw1 (bridge)
      +--------+--------+--------+
      |        |        |        |
     h1       h2       h3       r1 ------------- srv
   (none)  10.4.1.70  192.168   10.4.1.65     10.4.1.200/25
             /26      .77.3/24    /26
                                  r1 eth1 is 10.4.1.129/25
```

The LAN is `10.4.1.64/26`. r1 routes between it and `10.4.1.128/25`, where srv
lives. h3 is plugged into the same switch but was numbered from an unrelated
subnet, and h1 has no address at all.

`netlab up 4.1` also prints a **drill**: a random address and prefix to do the
arithmetic on. `netlab check` asks for the answers.

1. Before configuring anything, work out on paper the network address,
   broadcast address and usable range of `10.4.1.64/26`.
2. Give h1 the **last usable address** of the LAN, with the right prefix
   length. Look at `ip route show` and `ip route show table local` and find the
   three routes described above.
3. **Predict**, then check with `ip route get` on h1: what is the next hop for
   `10.4.1.70`? For `10.4.1.127`? For `10.4.1.200`?
4. The last one fails. Add a default route through r1 and try again.
5. Run `tcpdump -l -n -e -i eth0 arp or icmp` on h1 in one shell. From another,
   empty the neighbour table (`ip neigh flush dev eth0`) and ping `10.4.1.200`.
   Which IP address does the ARP request ask for? Which MAC is the echo
   request sent to?
6. Ping h3 (`192.168.77.3`) from h1. Read the error and say which node sent it
   and why.
7. Make h1 and h3 talk **directly**, without giving either of them a second
   address and without involving r1. One route on h1 is not enough: watch with
   tcpdump on h3 what arrives and what does not come back, then fix that too.
8. Do the drill.

Then run `netlab check`.

## Review questions

<details><summary>A host is configured 192.168.1.10/16 on a network that is really 192.168.1.0/24, with gateway 192.168.1.1. What works and what breaks?</summary>

Everything in `192.168.1.0/24` works: those hosts are on-link under either
prefix. Anything else in `192.168.0.0/16`, say `192.168.5.9`, breaks: the host
believes it is on-link, ARPs for it on the local segment, and gets no answer.
Destinations outside the /16 still work through the gateway. A too-short
prefix fails only for the addresses it wrongly claims, which makes it easy to
miss.
</details>

<details><summary>Why does ARP ask for the gateway's address and not the destination's when pinging a remote host?</summary>

ARP resolves the next hop, and the route for a remote destination names the
gateway as next hop. The Ethernet frame is addressed to the gateway's MAC; the
IP header inside still carries the final destination. The gateway repeats the
process for its own next hop.
</details>

<details><summary>h1's route made 192.168.77.3 on-link, and h3 even answered h1's ARP request. Why did the ping still fail until h3 got a route?</summary>

Answering ARP needs no route: the reply goes straight back to the MAC that
asked. The echo reply is an IP packet for `10.4.1.126`, and h3 has to look
that up. With only its own connected /24 and no default route, the lookup
fails and nothing is sent. Reachability always needs a working route in both
directions.
</details>

<details><summary>In a firmware image a function computes `(a ^ b) & m` and branches on zero. What is it deciding?</summary>

Whether two addresses are in the same subnet. XOR leaves only the bits that
differ; masking keeps the network part; zero means the network parts are
equal. It is the on-link test written by hand.
</details>

<details><summary>How many /28 subnets fit in a /24, and what is the broadcast address of the third one in 192.168.9.0/24?</summary>

A /28 has 16 addresses, so 256 / 16 = 16 of them fit. They start at 0, 16, 32,
...; the third is `192.168.9.32/28`, which ends at `192.168.9.47`.
</details>

## Going deeper

- RFC 4632 (CIDR), RFC 1918 (private addresses), RFC 3021 (/31 links),
  RFC 5735 (special-use addresses)
- `man 8 ip-address`, `man 8 ip-route` (`ip route get`), `man 7 netdevice`
- `net/ipv4/devinet.c`, `net/ipv4/fib_frontend.c` (`fib_add_ifaddr`),
  `net/ipv4/ip_output.c` (`ip_finish_output2`)
