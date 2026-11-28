# 3.2 Write an ARP scanner

## Why this matters

The fastest, most reliable way to enumerate live hosts on a local segment is
ARP, not ICMP. A host can firewall away pings, refuse every TCP port, and go
completely dark to IP-layer probes — but if it wants to use the network at all
it *must* answer ARP for its own address, because that answer is what lets
anyone send it a frame in the first place. For anyone doing asset discovery,
incident response, or bring-up of an embedded device on a bench network, an ARP
sweep is the ground truth of "what is on this wire." Writing one yourself (as
`arp-scan` and the ARP mode of `nmap -PR` do internally) nails down the frame
format and the ioctl interface to interface configuration. This is a
same-segment technique for networks you are authorised to probe.

## Concepts

**Reading your own interface with ioctls.** Before you can build a request you
need the interface's own IPv4 address, netmask and MAC. The classic path is
`ioctl()` on any `AF_INET` socket with a `struct ifreq` (`<net/if.h>`,
`<linux/sockios.h>`):

| Request | Fills in |
|---|---|
| `SIOCGIFADDR` | `ifr_addr` — IPv4 address (`struct sockaddr_in`) |
| `SIOCGIFNETMASK` | `ifr_netmask` — subnet mask |
| `SIOCGIFHWADDR` | `ifr_hwaddr` — MAC (`sa_family` `ARPHRD_ETHER`, 6 bytes) |
| `SIOCGIFINDEX` | `ifr_ifindex` — the index you bind the packet socket to |

Address AND mask together give you the range: everything from
`(addr & mask) + 1` to `(broadcast - 1)` is a candidate host address.

**Building the request.** Fill a `struct ether_arp`: `arp_hrd = htons(1)`,
`arp_pro = htons(ETH_P_IP)`, `arp_hln = 6`, `arp_pln = 4`,
`arp_op = htons(ARPOP_REQUEST)`, sender MAC and IP = yours, target MAC = zeros,
target IP = the address you are probing. Prepend a 14-byte Ethernet header with
destination `ff:ff:ff:ff:ff:ff`, source your MAC, EtherType `ETH_P_ARP`. Send
it with the `AF_PACKET` socket and `sockaddr_ll` you already know from module 1.

**A kernel-side filter for free.** Bind the receive socket with
`htons(ETH_P_ARP)` (in `socket()` or in the `sll_protocol` you bind). The
kernel then delivers only ARP frames to you — you never see the IP flood on a
busy segment, with no BPF program needed. You still must check each reply's
opcode is `ARPOP_REPLY` and that `arp_spa` (sender protocol address) is one you
probed.

**Pacing and buffers.** Blasting thousands of requests with no gaps can
overrun the socket receive buffer so replies are dropped before you read them.
For a /24 it does not matter; for anything larger, send in batches or set a
sane `SO_RCVBUF`, and keep reading replies *while* you send. A simple, robust
structure: send all requests, then read replies until a ~1 second timeout with
no new ones.

**ARP vs ICMP discovery.**

- ICMP echo can be dropped by a host firewall or by `icmp_echo_ignore_all`; a
  live host can be invisible to ping.
- ARP cannot be refused by the target and still have it on the network: the
  reply is how the host becomes reachable at all. The only limit is scope — ARP
  stays within one broadcast domain, so you only see your own segment, never
  anything past a router.

**What it looks like to a defender.** A burst of broadcast ARP requests for
every address in the subnet, from one MAC, in a fraction of a second, is an
unmistakable signature. IDS and managed switches flag exactly this pattern
(it is also what ARP cache poisoning tools generate), so an ARP sweep is loud,
not stealthy. Good to know from both sides of the job.

## In the kernel and in C

- `ioctl` requests `SIOCGIF*` are handled in `net/core/dev_ioctl.c` →
  `dev_ifconf`/`dev_ifsioc`. In a disassembler the request numbers are
  distinctive: `SIOCGIFADDR` `0x8915`, `SIOCGIFNETMASK` `0x891b`,
  `SIOCGIFHWADDR` `0x8927`, `SIOCGIFINDEX` `0x8933`.
- Binding the packet socket to `ETH_P_ARP` sets `po->prot_hook.type`, and the
  kernel's `__netif_receive_skb_core` only delivers matching frames — a
  protocol filter without touching BPF.
- The address maths is plain 32-bit: network = `addr & mask`,
  broadcast = `network | ~mask`, host count = `~ntohl(mask)`. Beware a /31 or
  /32 (no usable host range) and the off-by-one at network/broadcast.

## Lab

```
            sw1 (bridge)
      +------+--+--+--+------+
      |      |     |     |   |
     h1     h2    h3    h4  h5     all on 10.3.2.0/24
   .1     (four others at randomised last octets)
```

`arpscan.c` is stubbed with arg parsing and the ioctl helper signatures in
place. Implement the TODOs:

1. Read the interface's IPv4 address, mask and MAC.
2. For each host address in the subnet (skip network, broadcast, and your own
   address), send an ARP request.
3. Read replies for about a second; for each `ARPOP_REPLY`, record
   `sender IP → sender MAC`.
4. Print one line per responder, `"<ip> <mac>\n"`, sorted by IP ascending, and
   nothing else on stdout.

Build and try it: `netlab sh h1`, then `./bin/arpscan eth0` (the runner builds
`bin/arpscan` for you when you `netlab check`; to build by hand, `make`).
Cross-check against `ip neigh` after a scan.

Then run `netlab check`.

## Review questions

<details><summary>A host answers ARP but drops all pings. Which tool finds it, and why?</summary>

The ARP scan. Answering ARP is not optional for a host that wants to be
reachable, so it cannot hide at layer 2 the way it can at layer 3. Ping depends
on ICMP, which the host (or its firewall) is free to ignore.
</details>

<details><summary>Why bind the receive socket to ETH_P_ARP instead of ETH_P_ALL and filtering in code?</summary>

It pushes the filter into the kernel: only ARP frames are ever copied to your
socket, so on a busy segment you are not woken for and do not have to parse the
IP flood. Less CPU, fewer dropped replies, less code.
</details>

<details><summary>Your scan misses hosts on a /20 but works on a /24. What is the likely cause?</summary>

Receive-buffer overrun or timing: 4094 requests sent back to back can fill
`SO_RCVBUF` so replies are dropped before you read them, and a fixed short
timeout may end before slow responders answer. Interleave reading with sending,
raise the buffer, and pace the sends.
</details>

<details><summary>Why can't an ARP scan see hosts behind the default gateway?</summary>

ARP is link-local: requests are broadcast and broadcasts do not cross a router.
You only ever enumerate your own broadcast domain. To reach another subnet you
would scan from a host on that subnet.
</details>

## Going deeper

- `arp-scan`(1) and its source; `nmap -PR`
- `man 7 netdevice` (the `SIOCGIF*` ioctls), `man 7 packet`
- `net/core/dev_ioctl.c`
