# 5.5 Talking to the routing table over netlink

## Why this matters

Every `ip` command you have typed in this course is a netlink conversation:
`ip` opens a socket, sends the kernel a binary message, and prints the
reply. The same socket interface is what NetworkManager, systemd-networkd,
DHCP clients, routing daemons and VPN software use to configure the network,
and what a statically linked implant uses to read a machine's interfaces and
routes without running a single external command. If you can build and parse
these messages yourself, no network configuration code is opaque any more:
in a trace or a disassembly you can read off exactly what a program asked the
kernel to do. This lab has you write the two halves, a dump and a change, for
the routing table.

## Concepts

**Netlink is a socket family.** `socket(AF_NETLINK, SOCK_RAW, protocol)`
gives a datagram socket whose peer is the kernel. The protocol selects a
subsystem:

| Protocol | Number | Subsystem |
|---|---|---|
| `NETLINK_ROUTE` | 0 | links, addresses, routes, neighbours, rules: **rtnetlink** |
| `NETLINK_SOCK_DIAG` | 4 | socket listings (`ss`) |
| `NETLINK_NETFILTER` | 12 | nftables, conntrack |
| `NETLINK_KOBJECT_UEVENT` | 15 | device hotplug events (udev) |
| `NETLINK_GENERIC` | 16 | everything newer: nl80211, WireGuard, ethtool |

Addresses are `struct sockaddr_nl` (12 bytes): family, padding, a 32-bit
port id `nl_pid` and a multicast group mask `nl_groups`. The kernel is port
0. A program binds with `nl_pid` 0 and the kernel assigns it a port.

**Every message starts with `struct nlmsghdr`**, 16 bytes, in *host* byte
order:

| Field | Size | |
|---|---|---|
| `nlmsg_len` | 4 | length of the whole message, header included |
| `nlmsg_type` | 2 | what the message is |
| `nlmsg_flags` | 2 | request modifiers |
| `nlmsg_seq` | 4 | chosen by the sender; replies echo it |
| `nlmsg_pid` | 4 | sender's port id (0 is fine in requests) |

After it comes a fixed structure that depends on the type, and after that a
list of **attributes**. For routes the fixed part is `struct rtmsg`, 12
bytes:

| Field | Size | Example |
|---|---|---|
| `rtm_family` | 1 | `AF_INET` 2 |
| `rtm_dst_len` | 1 | prefix length |
| `rtm_src_len`, `rtm_tos` | 1 + 1 | 0 |
| `rtm_table` | 1 | `RT_TABLE_MAIN` 254 |
| `rtm_protocol` | 1 | who installed it: `RTPROT_KERNEL` 2, `RTPROT_BOOT` 3, `RTPROT_STATIC` 4 |
| `rtm_scope` | 1 | `RT_SCOPE_UNIVERSE` 0, `RT_SCOPE_LINK` 253 |
| `rtm_type` | 1 | `RTN_UNICAST` 1 (lab 5.2 has the others) |
| `rtm_flags` | 4 | |

An attribute is a `struct rtattr` (`rta_len` 2 bytes, `rta_type` 2 bytes)
followed by its payload. `rta_len` counts the 4-byte header and the payload
but not the padding that follows: every attribute, and every message, starts
on a **4-byte boundary**. Route attributes include `RTA_DST` 1,
`RTA_OIF` 4, `RTA_GATEWAY` 5, `RTA_PRIORITY` 6 (the metric), `RTA_PREFSRC`
7 and `RTA_TABLE` 15. Addresses inside attributes are raw bytes in network
order; integers are in host order.

Absence carries meaning. A default route has no `RTA_DST` (and
`rtm_dst_len` 0). An on-link route has no `RTA_GATEWAY`.

Here is `ip route add 10.5.50.0/24 via 10.5.5.1 proto static` as it goes to
the kernel from a little-endian machine, 44 bytes:

```
2c 00 00 00              nlmsg_len    44
18 00                    nlmsg_type   24  RTM_NEWROUTE
05 06                    nlmsg_flags  0x0605  REQUEST|ACK|EXCL|CREATE
01 00 00 00              nlmsg_seq    1
00 00 00 00              nlmsg_pid    0
02 18 00 00              rtmsg: family 2, dst_len 24, src_len 0, tos 0
fe 04 00 01                     table 254, protocol 4, scope 0, type 1
00 00 00 00                     rtm_flags
08 00 01 00 0a 05 32 00  rtattr len 8, type 1 RTA_DST      10.5.50.0
08 00 05 00 0a 05 05 01  rtattr len 8, type 5 RTA_GATEWAY  10.5.5.1
```

**Message types and flags.** rtnetlink types come in NEW/DEL/GET triples:
`RTM_NEWLINK` 16, `RTM_NEWADDR` 20, `RTM_NEWROUTE` 24, `RTM_DELROUTE` 25,
`RTM_GETROUTE` 26, `RTM_NEWNEIGH` 28, `RTM_NEWRULE` 32. Three types below 16
are control messages common to all of netlink: `NLMSG_NOOP` 1, `NLMSG_ERROR`
2, `NLMSG_DONE` 3.

| Flag | Value | Meaning |
|---|---|---|
| `NLM_F_REQUEST` | 0x001 | set on everything sent to the kernel |
| `NLM_F_MULTI` | 0x002 | part of a multi-message reply |
| `NLM_F_ACK` | 0x004 | please confirm |
| `NLM_F_DUMP` | 0x300 | on a GET: return the whole table |
| `NLM_F_REPLACE` | 0x100 | on a NEW: overwrite an existing object |
| `NLM_F_EXCL` | 0x200 | on a NEW: fail if it exists |
| `NLM_F_CREATE` | 0x400 | on a NEW: create if it does not exist |

The values overlap on purpose; which meaning applies depends on the message
type. `ip route add` is CREATE|EXCL, `ip route replace` is CREATE|REPLACE,
`ip route change` is REPLACE alone.

**A dump** is answered with many messages of the corresponding NEW type
(`RTM_NEWROUTE` for a route dump), each flagged `NLM_F_MULTI`, spread over
as many datagrams as needed and finished by one `NLMSG_DONE`. One `recv()`
returns one datagram, which usually holds several messages back to back, so
the receive code is two nested loops: over the messages in the buffer, and
over the attributes in each message. A route dump for `AF_INET` returns
every table, the `local` table included, and every route type. Filtering is
the program's job.

**An acknowledgement** is an `NLMSG_ERROR` message whose payload is a
`struct nlmsgerr`: a signed `error` followed by a copy of the header of the
request it answers. `error` is 0 for success and a negated errno for
failure (`-17`, `EEXIST`, when a route added with `NLM_F_EXCL` is already
there). The kernel sends one for every failed request, and for successful
ones only if `NLM_F_ACK` was set. A program that does not ask for and read
the ACK never learns whether its change happened.

Reading needs no privilege. Changing anything needs `CAP_NET_ADMIN`, and
without it the ACK carries `-EPERM`.

**Notifications.** A socket bound with bits set in `nl_groups` receives a
copy of every change of that kind, made by anyone: `RTMGRP_LINK` 0x1,
`RTMGRP_IPV4_IFADDR` 0x10, `RTMGRP_IPV4_ROUTE` 0x40. `ip monitor` is that
socket with a printer attached, and it is how daemons notice a cable being
pulled.

## In the kernel and in C

- The macros in `<linux/netlink.h>` and `<linux/rtnetlink.h>` do the
  arithmetic. `NLMSG_ALIGN(n)` is `(n + 3) & ~3`. `NLMSG_LENGTH(n)` is
  `n + 16`. `NLMSG_DATA(nh)` points just past the header. `NLMSG_OK(nh, len)`
  checks that a whole message is left in `len` bytes, and `NLMSG_NEXT(nh,
  len)` steps to the next one and reduces `len`. `RTA_LENGTH`, `RTA_DATA`,
  `RTA_OK` and `RTA_NEXT` are the same for attributes. `RTM_RTA(rtm)` is the
  first attribute after a `struct rtmsg` and `RTM_PAYLOAD(nh)` the number of
  attribute bytes.
- Always check with `NLMSG_OK`/`RTA_OK` before touching a message or
  attribute. The lengths come from the other side, and code that trusts them
  reads past its buffer. Netlink parsers, in the kernel and in daemons, have
  a long history of exactly that bug.
- Kernel side: `netlink_sendmsg()` passes the datagram to the protocol's
  input function, `rtnetlink_rcv()`, and `netlink_rcv_skb()` calls
  `rtnetlink_rcv_msg()` (`net/core/rtnetlink.c`) for each message. That
  looks up the handler registered for (family, type) with `rtnl_register()`:
  for IPv4 routes `inet_rtm_newroute()`, `inet_rtm_delroute()` and the dump
  function `inet_dump_fib()`, all in `net/ipv4/fib_frontend.c`.
  `rtm_to_fib_config()` turns the message into a `struct fib_config`, and
  `fib_table_insert()` puts it in the trie. `netlink_ack()` builds the
  `NLMSG_ERROR` reply.
- A dump is driven by the reader: `netlink_dump()` calls the dump function
  to fill one buffer, queues it, and continues when the socket has room
  again. If the table changes in between, the dump can be inconsistent, and
  the kernel says so with the flag `NLM_F_DUMP_INTR` (0x10).
- `ip` prints messages such as `Error: Nexthop has invalid gateway.` that
  are more specific than an errno. They come from **extended
  acknowledgements**: after `setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK,
  ...)` (level 270, option 11) the kernel appends attributes to the
  `nlmsgerr`, one of them a text string.
- Real programs rarely hand-roll this. `libmnl` and `libnl` wrap it, and
  their imported names (`mnl_socket_open`, `mnl_attr_put`, `nl_send_auto`,
  `rtnl_route_add`) tell you as much as the constants do.
- In a disassembler: `socket(16, 3, 0)` and a `bind()` with a 12-byte
  address. Messages are built in a stack buffer: a store of the total length
  at offset 0, a 16-bit `0x18`, `0x19` or `0x1a` at offset 4, and flags like
  `0x605` or `0x301` at offset 6. Receive code is the nested loop, with
  `(len + 3) & ~3` (`add 3; and -4`) advancing the pointer, a compare of the
  type against 3 (`NLMSG_DONE`) and 2 (`NLMSG_ERROR`) as loop exits, and a
  `switch` on the 16-bit attribute type inside. Statically linked BusyBox
  `ip` contains all of it.

## Lab

```
 h1 ------------- r1 ------------- h2
   10.5.5.0/24       10.5.50.0/24
 .2            .1  .1            .2
```

h1 has no default route and cannot reach h2. Its routing tables hold a
deliberate mixture: connected, gatewayed and on-link routes, a host route, a
blackhole, and a route in table 77.

1. On h1, compare `ip route` with `ip route show table all`. The second is
   what a dump returns; the first is what your program must print.
2. If `strace` is installed (`apt install strace`), watch the conversation:
   `strace -e trace=network ip route show` on h1. Find the `socket()` call,
   the request with its type and flags, and the replies. strace decodes
   netlink messages field by field.
3. **Write `rtnl`.** In `rtnl.c`, implement `nl_open()`, `add_attr()` and
   `do_dump()`. Build with `make` and run
   `netlab sh h1 ./bin/rtnl dump`. The output must be the unicast routes of
   table `main` and nothing else, in the format `print_route()` produces.
4. Implement `do_add()`. In a second shell on h1 run `ip monitor route`,
   then add the missing route:
   `./bin/rtnl add 10.5.50.0/24 10.5.5.1`. The monitor shows the kernel's
   notification; `ip route` shows the route with `proto static`; h2 answers
   ping.
5. Run the same command again, and then try a gateway h1 is not connected
   to (`192.0.2.1`). Your program must report the kernel's refusal and exit
   1. Compare your message with what `ip route add` prints for the same
   mistakes, and explain where `ip` gets the extra text.
6. Delete your route with `ip route del 10.5.50.0/24`, and remove `NLM_F_ACK`
   from your request temporarily. What does `recv()` do now after a
   successful add, and after a failing one?

Then run `netlab check`.

## Review questions

<details><summary>Why must the receive loop keep calling recv() after it has processed the first buffer of a dump?</summary>

A dump is a multipart reply. The kernel fills one buffer, hands it over and
continues from where it stopped when asked again. Only `NLMSG_DONE` marks
the end. A program that stops after one `recv()` silently loses every route
that did not fit in the first datagram, a bug that shows up only on machines
with large tables.
</details>

<details><summary>What is the rta_len of an RTA_OIF attribute, and how many bytes does a 5-byte payload occupy in the message?</summary>

`RTA_OIF` carries a 4-byte interface index, so `rta_len` is 4 + 4 = 8. A
5-byte payload gives `rta_len` 9, and the next attribute starts at the next
multiple of 4, so it occupies 12 bytes. The length field records 9; the
padding is implied.
</details>

<details><summary>A trace shows sendto() on a netlink socket with nlmsg_type 0x18 and flags 0x501. What was the program doing?</summary>

Type 24 is `RTM_NEWROUTE`. Flags `0x501` are REQUEST (1), CREATE (0x400) and
REPLACE (0x100): the equivalent of `ip route replace`. No `NLM_F_ACK`
(0x4), so the program will only hear back if the request fails.
</details>

<details><summary>You extend rtnl to print each route's table id from rtm_table. A route in table 300 is printed as table 252. Why?</summary>

`rtm_table` is one byte and cannot hold 300. For ids above 255 the kernel
stores `RT_TABLE_COMPAT` (252) there and puts the real id in the 32-bit
`RTA_TABLE` attribute. The attribute is sent for every route, so read the
table id from it and treat `rtm_table` as a fallback.
</details>

<details><summary>How can a program learn that an interface's address changed without polling?</summary>

Open a `NETLINK_ROUTE` socket, bind it with `RTMGRP_IPV4_IFADDR` (and
`RTMGRP_LINK`, `RTMGRP_IPV4_ROUTE` as needed) in `nl_groups`, and block in
`recv()`. The kernel multicasts an `RTM_NEWADDR` or `RTM_DELADDR` message to
every subscriber when an address is added or removed.
</details>

## Going deeper

- `man 7 netlink`, `man 7 rtnetlink`, `man 3 netlink`, `man 3 rtnetlink`
- RFC 3549 (netlink as a protocol), `Documentation/userspace-api/netlink/`
  in the kernel tree
- `include/uapi/linux/netlink.h`, `include/uapi/linux/rtnetlink.h`,
  `net/core/rtnetlink.c`, `net/ipv4/fib_frontend.c`
- iproute2's `lib/libnetlink.c` (`rtnl_talk`, `rtnl_dump_filter`): the
  production version of what you just wrote
- libmnl's `examples/rtnl/` directory
