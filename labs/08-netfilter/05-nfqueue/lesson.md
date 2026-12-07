# 8.5 Packets in user space: NFQUEUE

## Why this matters

A rule can match what nftables has an expression for. An inline intrusion
prevention system, a transparent proxy that edits requests, a tool that
delays or corrupts chosen packets for a test, or a per-application
firewall that asks the user "allow this?" all need more than that: a
real program has to look at the packet, and the packet has to wait until
the program has decided.

Netfilter has a verdict for exactly this. **NF_QUEUE** means "hand the
packet to user space and hold it". Suricata and Snort in inline mode,
OpenSnitch, many censorship-circumvention and packet-mangling tools, and
a fair number of vendor daemons in firmware are built on it. For
research it is the shortest way to put your own code in the forwarding
path of a real stack: no kernel module, no raw-socket race against the
kernel, and you may change the packet.

This lab writes such a program against the kernel interface itself, with
no library, as lab 5.5 did for routes.

## Concepts

**The verdict.** A rule ends in `queue` instead of `accept` or `drop`:

```
udp dport 9000 queue num 42
```

The kernel takes the packet off its path, puts it on queue 42, and sends
a copy in a message to the program that is bound to queue 42. Nothing
more happens to the packet until that program answers with a verdict
naming the packet's id: accept or drop, optionally with new packet
contents. On accept, the packet continues from where it stopped: the
remaining functions at that hook, then the rest of its path.

```
 packet --> hook --> rule: queue num 42 --+              +--> rest of the path
                                          v              |
                          kernel: queue 42 [id 7][id 8]  |   (held here)
                                          |              ^
                                  message |              | verdict(id 7, accept [, new bytes])
                                          v              |
                                   +-------------------------+
                                   |  your program           |
                                   +-------------------------+
```

**The kernel waits.** The packet is not copied to you while the original
travels on (that is what a capture does). It is *held*. A
program that is slow makes the network slow; a program that forgets to
answer for one kind of packet makes that kind of packet disappear, and
its queue slot stays taken.

**Nobody listening.** If no program is bound to the queue, the packet is
dropped. A rule can say otherwise: `queue num 42 bypass` accepts packets
while nobody is bound. That choice is the classic one of a security
device: when the inspector dies, does traffic stop (fail closed) or pass
uninspected (fail open)?

**A full queue.** The queue has a maximum length (1024 packets by
default). When it is full, further packets are dropped, unless the
program asked for fail-open behaviour when it configured the queue.

**One program per queue.** A queue belongs to the socket that bound it;
a second program cannot bind the same number. To spread load over several
workers, a rule can distribute flows over a range of queues
(`queue num 0-3 fanout`), one worker per queue, with all packets of one
flow going to the same worker.

**How much of the packet you get.** The program chooses a *copy mode*:
nothing, metadata only, or the packet up to a *copy range* of bytes.
A program that decides on headers alone asks for a small range and saves
the copying; a program that rewrites payload must ask for everything, or
it will send back a truncated packet.

**Changing the packet.** A verdict may carry replacement bytes. The
kernel swaps them in and continues with the new packet, whose length may
differ from the old one. The kernel does not look at what you wrote: the
IP header checksum, the UDP or TCP checksum, and the IP total length are
yours to get right. A UDP datagram with a wrong checksum is forwarded
without complaint, and silently discarded by the receiving host.

**The transport is netlink.** Same socket family as lab 5.5, a different
protocol number: `NETLINK_NETFILTER`, which nftables and conntrack use
too. Messages have the usual `struct nlmsghdr`, then a small
`struct nfgenmsg`, then attributes (type, length, value, padded to four
bytes). Three message types matter:

| Message | Direction | Contents |
|---|---|---|
| `NFQNL_MSG_CONFIG` | program → kernel | bind to a queue; set copy mode and range, queue length, flags |
| `NFQNL_MSG_PACKET` | kernel → program | packet id, hook, interfaces, mark, timestamp, the packet bytes |
| `NFQNL_MSG_VERDICT` | program → kernel | packet id, verdict, optionally a mark and new packet bytes |

The queue number is not an attribute: it travels in the `res_id` field of
`struct nfgenmsg`, in network byte order.

## In the kernel and in C

- Everything is in `<linux/netfilter/nfnetlink_queue.h>` and
  `<linux/netfilter/nfnetlink.h>`:

  ```c
  struct nfgenmsg {                 /* after every nlmsghdr of this family */
      __u8   nfgen_family;          /* AF_UNSPEC here */
      __u8   version;               /* NFNETLINK_V0 */
      __be16 res_id;                /* the queue number */
  };
  struct nfqnl_msg_config_cmd    { __u8 command; __u8 _pad; __be16 pf; };
  struct nfqnl_msg_config_params { __be32 copy_range; __u8 copy_mode; } __attribute__((packed));
  struct nfqnl_msg_packet_hdr    { __be32 packet_id; __be16 hw_protocol; __u8 hook; } __attribute__((packed));
  struct nfqnl_msg_verdict_hdr   { __be32 verdict; __be32 id; };
  ```

  `nlmsg_type` is `(NFNL_SUBSYS_QUEUE << 8) | message`, with
  `NFNL_SUBSYS_QUEUE` 3 and `NFQNL_MSG_PACKET` 0, `NFQNL_MSG_VERDICT` 1,
  `NFQNL_MSG_CONFIG` 2: so 0x0300, 0x0301, 0x0302 on the wire. Multi-byte
  fields inside the attributes are big-endian, unlike rtnetlink's.
- Attributes of a packet message: `NFQA_PACKET_HDR` (1), `NFQA_MARK`,
  `NFQA_TIMESTAMP`, `NFQA_IFINDEX_INDEV`, `NFQA_IFINDEX_OUTDEV`,
  `NFQA_HWADDR`, `NFQA_PAYLOAD` (10): the packet from the network header
  on, no Ethernet header. Of a verdict: `NFQA_VERDICT_HDR` (2), and
  optionally `NFQA_MARK` and `NFQA_PAYLOAD`.
- Configuration: `NFQA_CFG_CMD` with `NFQNL_CFG_CMD_BIND` /
  `NFQNL_CFG_CMD_UNBIND`; `NFQA_CFG_PARAMS` with `NFQNL_COPY_NONE`,
  `NFQNL_COPY_META` or `NFQNL_COPY_PACKET`; `NFQA_CFG_QUEUE_MAXLEN`;
  `NFQA_CFG_FLAGS` and `NFQA_CFG_MASK` for `NFQA_CFG_F_FAIL_OPEN`,
  `NFQA_CFG_F_CONNTRACK`, `NFQA_CFG_F_GSO` and others. Binding needs
  `CAP_NET_ADMIN`.
- Kernel side, `net/netfilter/nf_queue.c` and `nfnetlink_queue.c`: a hook
  function returning `NF_QUEUE` makes `nf_hook_slow()` call `nf_queue()`,
  which wraps the skb and the hook state in a `struct nf_queue_entry`
  and calls `nfqnl_enqueue_packet()`. That finds the
  `struct nfqnl_instance` for the queue number, builds the netlink
  message (`nfqnl_build_packet_message()`), links the entry into the
  instance's list and sends the message to the bound socket. Your verdict
  arrives in `nfqnl_recv_verdict()`, which looks the entry up by id,
  applies `NFQA_PAYLOAD` with `nfqnl_mangle()`, and calls
  `nf_reinject()`. That resumes the walk over the hook's functions after
  the one that queued the packet, and finally calls the `okfn` that
  `NF_HOOK` was given (lab 8.1).
- When the bound socket is closed, the kernel destroys the instance and
  drops whatever was still queued. A program that crashes therefore
  leaves no stuck packets, only a queue with nobody on it.
- The receive side has two traps. If packets arrive faster than the
  program reads, the socket's receive buffer overflows, the kernel drops
  the messages (and with them the packets, which nobody will ever give a
  verdict for until the queue is flushed), and `recv()` returns
  `ENOBUFS`. And `NLMSG_NEXT()` subtracts the *aligned* length of a
  message from the remaining byte count; a message whose length is not a
  multiple of four can take an unsigned remainder below zero, after which
  `NLMSG_OK()` approves a header in memory you never received. Keep the
  remainder signed. The skeleton's loop does.
- The UDP checksum is the Internet checksum of module 4 over a
  pseudo-header (source address, destination address, zero, protocol 17,
  UDP length), the UDP header and the payload. In IPv4 the value 0 in the
  field means "no checksum" and is accepted by receivers; a checksum that
  computes to 0 is therefore sent as 0xffff.
- The library most programs use is `libnetfilter_queue`: `nfq_open()`,
  `nfq_create_queue(h, num, callback, data)`, `nfq_set_mode(qh,
  NFQNL_COPY_PACKET, range)`, a `recv()` loop feeding
  `nfq_handle_packet()`, and `nfq_set_verdict(qh, id, NF_ACCEPT, len,
  buf)` in the callback. In a disassembler those imports are the whole
  story: find the callback passed to `nfq_create_queue()` and you have
  the packet handler. Without the library, look for
  `socket(16, 3, 12)` (`AF_NETLINK`, `SOCK_RAW`, `NETLINK_NETFILTER`) and
  the constants 0x0302 and 0x0301 being stored in a message header. The
  matching rule is `-j NFQUEUE --queue-num N` (with `--queue-bypass`) in
  iptables scripts, `queue num N` in nftables. Kernel-side, a vendor
  module can return `NF_QUEUE` itself; the queue number is then in the
  upper 16 bits of the verdict (`NF_QUEUE_NR(n)`).

## Lab

```
 h1 10.8.5.2 ---- r1 ---- 10.8.6.2 h2
```

h2 echoes every datagram it receives on UDP port 9000. r1's forward
chain hands every datagram for that port to a queue. `netlab status`
shows the queue number (it differs per run) and the command that sends
one datagram and waits for the echo.

1. Send a datagram from h1 before writing anything. What comes back?
   Ping h2: does that work? Read r1's ruleset and explain both results.
2. Add the word `bypass` to the rule (delete and re-add it, or use
   `nft replace rule` with the rule's handle from `nft -a list ruleset`)
   and send again. Then put the rule back as it was: a check expects the
   original behaviour.
3. Read `nfq.c` and `<linux/netfilter/nfnetlink_queue.h>` side by side.
   **Implement `queue_bind()`.** Build with `make` and run
   `netlab sh r1 ./bin/nfq QUEUE`. It should now stay running instead of
   failing, and if you run a second copy with the same number, that one
   should report the kernel's refusal.
4. With your program bound but `handle_packet()` still empty, send three
   datagrams. None comes back. Stop the program. Where were those three
   packets, and what happened to them when you stopped it?
5. **Implement `send_verdict()` and `handle_packet()`**, with `decide()`
   still accepting everything. Datagrams are echoed again. Print the
   packet id and the hook number from `NFQA_PACKET_HDR` while you test:
   which hook is it, and how do the ids run?
6. **Implement `decide()`**: the drop rule first, then the rewrite. Watch
   the rewritten datagram arrive on h2 with tcpdump (`-vv` verifies the
   UDP checksum). Get the checksum wrong on purpose once: the datagram
   still arrives at h2's interface. Why is there no echo, and which
   counter in `nstat -az` on h2 moved?
7. Set the copy range to 64 in `queue_bind()` and send a rewrite request
   with a long payload. What arrives at h2? Set it back.
8. Send a rewrite request with an odd number of payload bytes, and one
   with an even number. Both must work; if your program crashes on one of
   them, read the comment above the receive loop in `main()` again and
   then look at how you walk the attributes.

Then run `netlab check`.

## Review questions

<details><summary>An inline IPS built on NFQUEUE crashes. What happens to traffic, and what decides it?</summary>

When its socket closes, the kernel destroys the queue instance and drops
the packets that were waiting. From then on the rule's `queue` verdict
finds nobody bound. Without `bypass` (iptables: `--queue-bypass`) every
matching packet is dropped: the network is down until the IPS restarts,
which is fail closed. With `bypass` the packets are accepted as if the
rule were not there: the network works, uninspected. Which one is
"right" is a policy question, and which one a given device does is worth
knowing: crash the inspector and you may have removed the inspection.
</details>

<details><summary>Your program changes one byte of a UDP payload and returns the packet. The receiver's application never sees it, though a capture on the receiver shows it arriving. Why?</summary>

The UDP checksum no longer matches. The kernel reinjects exactly the
bytes it was given and does not recompute transport checksums; routers
on the way do not check them either. The receiving host's UDP input
verifies the checksum, finds it wrong, increments `UdpInCsumErrors` and
discards the datagram. The program must recompute the checksum (or, in
IPv4 only, set it to 0, which means "none"). For a changed IP header the
same holds for the header checksum, and there the next router already
drops the packet.
</details>

<details><summary>Why can a program that only looks at TCP SYNs still not ignore the other packets it receives?</summary>

Every packet the kernel puts on the queue is held until a verdict names
its id. "Ignoring" a packet means it stays held: it never reaches its
destination, and it occupies one of the queue's slots. Once the queue is
full, new packets are dropped. So the program must answer every message,
if only with accept. The better fix is in the rule: queue only what the
program needs (`tcp flags syn queue num 1`), so the rest never leaves
the kernel.
</details>

<details><summary>What is the difference between observing forwarded packets with a packet socket and receiving them through NFQUEUE?</summary>

A packet socket gets a copy; the original is forwarded regardless and
has usually left before the program has looked at it. The program can
watch, and can inject additional packets, but it cannot stop or change
the one it saw. NFQUEUE takes the packet itself out of the path and
suspends it; the program's verdict decides whether and in what form it
continues. The price is that the program's latency is added to every
queued packet, and its failures become network failures.
</details>

<details><summary>A message from the queue has nlmsg_len 85. Where does the next message in the same buffer start, and what goes wrong in a loop that keeps the remaining length in a size_t?</summary>

Messages are aligned to four bytes, so the next one starts at offset 88.
`NLMSG_NEXT` subtracts 88 from the remaining length. If this was the
last message and the kernel delivered exactly 85 bytes, the remainder
becomes 85 - 88 = -3, which as an unsigned value is enormous.
`NLMSG_OK` then sees "plenty of bytes left", and the loop goes on to
interpret whatever lies behind the received data as a message. With a
signed remainder and a test for "at least a header left", the loop
ends.
</details>

## Going deeper

- `include/uapi/linux/netfilter/nfnetlink_queue.h`: all of the protocol
  fits on two screens
- `net/netfilter/nfnetlink_queue.c`, `net/netfilter/nf_queue.c`
- libnetfilter_queue and its documentation; the Python bindings
  (`NetfilterQueue`) together with scapy are the quick way to prototype
  a packet-rewriting tool
- `NFQNL_MSG_VERDICT_BATCH`: one verdict for all packets up to an id
- `NFQA_CFG_F_GSO`: receiving unsegmented large packets and packets
  whose checksum has not been filled in yet, and `NFQA_SKB_INFO`, which
  tells you so
- `NFQA_CFG_F_CONNTRACK`: getting the packet's conntrack entry along
  with it
- Verdict `NF_REPEAT` with a mark: send the packet through the hook
  again, with a rule that lets marked packets pass, the usual way to
  avoid queueing your own reinjected packets twice
- `man 8 nft`, "QUEUE STATEMENT": `fanout`, `bypass`, queue ranges
- nflog (`NFNL_SUBSYS_ULOG`, the `log group N` statement): the
  copy-only sibling, which tcpdump can read as interface `nflog:N`
