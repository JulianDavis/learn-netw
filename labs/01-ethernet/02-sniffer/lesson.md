# 1.2 Receiving frames with AF_PACKET

## Why this matters

A packet socket in receive mode is what tcpdump, DHCP clients, LLDP daemons,
`wpa_supplicant` (for EAPOL), and a great many vendor daemons are built on. In
firmware, "which process has a packet socket open, bound to what, with which
filter" is often the fastest way to find the code that parses
attacker-reachable frames before any firewall rule applies. Writing a sniffer
yourself shows you exactly what that code is handed.

## Concepts

**Where received frames go.** The driver pulls a frame off the NIC, wraps it
in an `sk_buff`, and calls into the core. `__netif_receive_skb_core()` then
does, in order:

1. Deliver a reference to every **tap**: handlers on the `ptype_all` lists.
   A packet socket opened with `ETH_P_ALL` is one of these.
2. Give the device's **rx_handler** a chance to steal the frame. This is how a
   bridge, bond or macvlan takes over an interface (module 2).
3. Deliver to the handler registered for the frame's EtherType: `ip_rcv` for
   `0x0800`, `arp_rcv` for `0x0806`, and so on. A packet socket opened with a
   *specific* protocol, such as `htons(ETH_P_ARP)`, sits here instead of in
   step 1.

So an `ETH_P_ALL` socket sees frames first, unmodified, including ones the
stack is about to drop. A protocol-specific socket sees only that EtherType
and only on receive.

**pkttype.** Before any of that, the driver calls `eth_type_trans()`, which
compares the destination MAC with the interface's own and stores a verdict in
`skb->pkt_type`. A packet socket reports it to you in `sll_pkttype`:

| Value | Name | Meaning |
|---|---|---|
| 0 | `PACKET_HOST` | destination is this interface's MAC |
| 1 | `PACKET_BROADCAST` | destination is `ff:ff:ff:ff:ff:ff` |
| 2 | `PACKET_MULTICAST` | destination has the group bit set |
| 3 | `PACKET_OTHERHOST` | unicast to someone else; the IP stack will drop it |
| 4 | `PACKET_OUTGOING` | not received at all: this host is transmitting it |

**Outgoing frames.** `ETH_P_ALL` sockets are also fed from the transmit path
(`dev_queue_xmit_nit()`), so a sniffer sees what the host sends. The socket
that sent a frame is not shown its own frame, but every other packet socket
is. Any program that reads frames and re-sends them on the same interface has
to skip `PACKET_OUTGOING`, or it will process its own output forever. That is
the first bug everyone hits in lab 2.2.

**One frame per read.** Packet sockets are datagram-like: each `recvfrom()`
returns exactly one frame. If your buffer is smaller than the frame, the rest
is **discarded silently** and the return value is the truncated size. Passing
`MSG_TRUNC` in the flags makes the call return the frame's real length
instead, so you can detect it. tcpdump's "snaplen" is this mechanism used on
purpose.

## In the kernel and in C

```c
int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

struct sockaddr_ll sll = {
    .sll_family   = AF_PACKET,
    .sll_protocol = htons(ETH_P_ALL),
    .sll_ifindex  = if_nametoindex("eth0"),
};
bind(fd, (struct sockaddr *)&sll, sizeof(sll));

struct sockaddr_ll from;
socklen_t fromlen = sizeof(from);
ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
```

- **Unbound, the socket receives from every interface.** `bind()` narrows it
  to one. Between `socket()` and `bind()` frames from all interfaces can
  already be queued. The clean idiom is to create the socket with protocol `0`
  (receives nothing) and supply the protocol in `bind()`; libpcap does this.
- `from` is filled per frame: `sll_ifindex` (where it arrived), `sll_pkttype`,
  `sll_protocol`, and the source MAC in `sll_addr`.
- Inside the kernel the socket's hook is a `struct packet_type` registered
  with `dev_add_pack()`; its callback is `packet_rcv()`. Frames are queued on
  the socket's receive queue and dropped when `SO_RCVBUF` is full. The drop
  count is available through `getsockopt(PACKET_STATISTICS)`; tcpdump prints
  it as "packets dropped by kernel".
- **Filters.** `setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, ...)`
  attaches a classic BPF program (`struct sock_fprog`) that runs in
  `packet_rcv()` before the frame is queued. Frames that fail it cost almost
  nothing. A daemon that wants only LLDP attaches a three-instruction filter
  instead of waking up for every frame. You met the instruction format in
  lab 0.2.
- High-rate capture does not use `recvfrom()` at all. `PACKET_RX_RING` maps a
  ring buffer shared with the kernel (`tpacket_rcv()`), which is what libpcap
  uses when it can.

In a disassembler: `recvfrom` with a non-NULL fifth argument, followed by a
byte compare at offset 10 of that buffer against 4, is
`from.sll_pkttype == PACKET_OUTGOING`. `setsockopt(fd, 1, 26, ...)` is
`SOL_SOCKET` / `SO_ATTACH_FILTER` on most architectures.

**stdio buffering.** When stdout is not a terminal, C buffers it in 4 KiB
blocks, and anything still buffered is lost if the process is killed. The
skeleton calls `setvbuf(stdout, NULL, _IOLBF, 0)` so each line is written
immediately; the checker reads your output from a file and depends on it.

## Lab

```
   h1 eth0 10.1.1.1/24 ================ eth0 10.1.1.2/24 h2
      02:00:00:00:01:00                    02:00:00:00:02:00
```

1. Implement `sniff.c`: `sniff IFACE` prints one line per frame, forever:

   ```
   <pkttype> <src mac> > <dst mac> 0x<ethertype> len <bytes>
   host 02:00:00:00:01:00 > 02:00:00:00:02:00 0x0800 len 98
   ```

   `pkttype` is one of `host`, `broadcast`, `multicast`, `otherhost`,
   `outgoing`. MACs are lower-case, the EtherType is four hex digits, and
   `len` is the number of bytes the frame has (header included).
2. Run it on h2 and ping h2 from h1 after flushing h1's neighbour table (as in
   lab 0.2). **Predict the lines first**: how many, which pkttype each, and
   which ones are `outgoing`.
3. Use your lab 1.1 `sendframe` from h1 to produce a `broadcast` line, a
   `multicast` line and an `otherhost` line on h2.
4. Run a second copy on h1 at the same time. The same ping is `outgoing` on
   one host and `host` on the other.
5. Shrink your receive buffer to 32 bytes and look at `len`. Then add
   `MSG_TRUNC` to the `recvfrom()` flags and look again. Restore the buffer
   afterwards.

Then run `netlab check`.

## Review questions

<details><summary>Your sniffer uses socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP)). Which lines disappear compared with ETH_P_ALL?</summary>

All ARP lines (wrong EtherType), and every `outgoing` line. Protocol-specific
packet sockets are fed only from the receive path; the transmit tap
(`dev_queue_xmit_nit`) only walks the `ptype_all` lists.
</details>

<details><summary>A daemon reads frames with a 1514-byte buffer. What happens when a 9000-byte jumbo frame, or a 64 KiB GRO-merged packet, arrives?</summary>

It gets the first 1514 bytes and the return value 1514, with no error. Code
that trusts a length field *inside* the frame rather than the returned size
will then read past the data it actually received. This is a real bug class
in packet-socket daemons.
</details>

<details><summary>Why can a sniffer bound to eth0 still print a frame that arrived on eth1 just after start-up?</summary>

The socket was live on all interfaces between `socket()` and `bind()`, and
frames queued in that window stay queued. Create the socket with protocol 0
and give the real protocol in `bind()` to close the window.
</details>

<details><summary>An nftables rule on h2 drops everything from h1. Does your sniffer on h2 still print h1's frames?</summary>

Yes. Taps run in step 1 of `__netif_receive_skb_core()`, before `ip_rcv` and
therefore before any netfilter hook. For the same reason a packet-socket
daemon is reachable by frames the firewall would have dropped.
</details>

## Going deeper

- `man 7 packet` (address fields, socket options, `PACKET_RX_RING`)
- `net/core/dev.c`: `__netif_receive_skb_core()`, `dev_queue_xmit_nit()`, `dev_add_pack()`
- `net/packet/af_packet.c`: `packet_rcv()`, `packet_recvmsg()`, `packet_do_bind()`
- `net/ethernet/eth.c`: `eth_type_trans()`
- `Documentation/networking/packet_mmap.rst`
