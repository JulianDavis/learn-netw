# 0.3 Decoding a frame by hand

## Why this matters

Wireshark will not be there when you are staring at a hex dump from a UART
log, a memory dump, or a buffer in a debugger. You already read structs out of
hex for a living; this lab maps the three most common network headers onto
that skill so you can do it without a reference.

## Concepts

Network headers are packed structs in **network byte order** (big-endian). A
frame is headers nested front to back: each header says what follows it.

**Ethernet II header: 14 bytes** (`struct ethhdr`, `<linux/if_ether.h>`)

| Offset | Size | Field |
|---|---|---|
| 0 | 6 | destination MAC |
| 6 | 6 | source MAC |
| 12 | 2 | EtherType: `0x0800` IPv4, `0x0806` ARP, `0x86DD` IPv6, `0x8100` VLAN tag |

**IPv4 header: 20 bytes without options** (`struct iphdr`, `<linux/ip.h>`)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version (high nibble, always 4) and IHL (low nibble, header length in 32-bit words) |
| 1 | 1 | DSCP / ECN (formerly TOS) |
| 2 | 2 | total length: IP header + everything after it, in bytes |
| 4 | 2 | identification |
| 6 | 2 | flags (top 3 bits: reserved, DF, MF) and fragment offset (low 13 bits, in units of 8 bytes) |
| 8 | 1 | TTL |
| 9 | 1 | protocol: `1` ICMP, `6` TCP, `17` UDP |
| 10 | 2 | header checksum |
| 12 | 4 | source address |
| 16 | 4 | destination address |

So the first byte of a typical IPv4 packet is `0x45`: version 4, IHL 5, which is
5 × 4 = 20 bytes. Seeing `45 00` fourteen bytes after two MAC addresses is how
you spot an IPv4 frame in a hex dump at a glance.

**UDP header: 8 bytes** (`struct udphdr`, `<linux/udp.h>`)

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | source port |
| 2 | 2 | destination port |
| 4 | 2 | length: UDP header + payload |
| 6 | 2 | checksum (`0` means "not computed", legal over IPv4 only) |

## In the kernel and in C

- Multi-byte fields need `ntohs()` / `ntohl()` on little-endian hosts. Kernel
  code marks them `__be16` / `__be32` so the `sparse` checker catches a missing
  conversion. In a decompiler, a `bswap` or a `rol ax, 8` right after a load
  from a packet buffer is one of these macros.
- `struct iphdr` declares `ihl` and `version` as bitfields whose order flips
  with `__LITTLE_ENDIAN_BITFIELD` / `__BIG_ENDIAN_BITFIELD`. C bitfield order
  is ABI-defined, so the header needs both layouts. Decompiled code usually
  shows this as `byte & 0x0f` and `byte >> 4`.
- Header length must be read from IHL, not assumed. Code that does
  `udp = (void *)ip + 20` is wrong whenever options are present, and that
  assumption is a classic source of parsing bugs.
- The IPv4 checksum is the one's-complement sum of the header's 16-bit words.
  A handy property: summing a header that includes a correct checksum gives
  `0xffff`.

## Lab

`netlab up 0.3` prints a hex dump of one Ethernet frame, freshly generated with
random addresses and ports. `netlab status` prints it again. Decode it with
nothing but the tables above, then run `netlab check` and answer the questions.

Work top down: split off the 14-byte Ethernet header, read the EtherType, then
decode the next header, and so on. Convert IP addresses byte by byte
(`c0 a8 01 0a` is `192.168.1.10`).

## Review questions

<details><summary>You see 45 c0 at the start of an IP header instead of 45 00. What changed?</summary>

The DSCP/ECN byte is `0xc0`: DSCP 48 (CS6, "network control"). Routing
protocols and some management daemons mark their packets this way. The header
is still 20 bytes.
</details>

<details><summary>The total length field says 60 but the captured frame is 74 bytes. Is something wrong?</summary>

No: 60 bytes of IP packet plus the 14-byte Ethernet header is 74. The reverse
case matters more: small IP packets get padded to the 60-byte Ethernet minimum,
so a frame can be *longer* than header + total length. Always trust the IP
total length, not the frame length, to find where the payload ends.
</details>

<details><summary>Why is a UDP checksum of 0 not allowed over IPv6?</summary>

IPv6 dropped the IP header checksum, so the UDP checksum (which also covers a
pseudo-header of the addresses) is the only protection against a misdelivered
packet. RFC 8200 makes it mandatory, with a narrow exception for some tunnels.
</details>

## Going deeper

- RFC 791 (IPv4), RFC 768 (UDP), RFC 1071 (checksum arithmetic)
- `include/uapi/linux/if_ether.h`, `ip.h`, `udp.h`
