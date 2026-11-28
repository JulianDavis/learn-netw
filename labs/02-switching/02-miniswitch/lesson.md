# 2.2 Write a learning switch in C

## Why this matters

Lab 2.1 described the switching algorithm; writing it removes any remaining
magic. It is also a pattern you will meet in the field: userspace forwarders
built on packet sockets turn up in VPN clients, in vendor "bridge daemons", in
test rigs and in implants. Having written one, you will recognise the shape
(one socket per interface, a `poll` loop, a MAC table) in a decompiler in
seconds, along with its usual bugs.

## Concepts

`miniswitch p1 p2 p3` does in userspace what `net/bridge` does in the kernel:

```
for each frame received on port IN:
    ignore it if this machine transmitted it        (see below)
    drop it if the source MAC is a group address    (never legal as a source)
    learn:  table[source MAC] = IN, refresh its timestamp
    if destination is broadcast or multicast:  flood
    else look up destination:
        not found, or entry too old:  flood
        found on IN:                  drop (filter)
        found on port OUT:            send to OUT only
flood = send to every port except IN
```

**Frames you sent yourself.** A packet socket bound to an interface is handed
frames going *out* of that interface as well as frames coming in, marked
`PACKET_OUTGOING` in `sll_pkttype`. The kernel skips one case: the socket
that transmitted a frame does not get its own copy (`skb_loop_sk()` in
`dev_queue_xmit_nit`). So with exactly one socket per port, used for both
directions, you will not see your own transmissions. But you will see
everything *else* that leaves the port: frames the host's own stack sends, or
frames from a second socket if you ever split receive and transmit. Treat one
of those as "received on this port" and you learn the sender's address on the
wrong port and forward the frame again. With a separate transmit socket that
is an instant loop: every frame you send comes back as input, forever. Always
check `sll_pkttype`. (`PACKET_IGNORE_OUTGOING`, a socket option since Linux
4.20, makes the kernel not queue them at all.)

**The MAC table.** The key is 48 bits (real switches add the VLAN ID). The
kernel uses a resizable hash table. Switch chips cannot resize, so they use a
fixed array of *buckets*, each holding a few entries ("4-way"): hash the MAC
to pick a bucket, then compare against its 4 slots. The skeleton uses that
design, 256 buckets of 4. Its consequence is worth knowing: a fifth address
that hashes to a full bucket cannot be learned even if the table is nearly
empty, and traffic to it is flooded. A MAC-flooding attacker does not need to
fill the whole table, only the right buckets.

**What userspace costs.** The kernel bridge forwards by passing one `sk_buff`
pointer from the receive path to the transmit path. Your switch pays, per
frame: a wakeup from `poll`, a `recvfrom` that copies the frame out of the
kernel, a `send` that copies it back in and allocates a new `sk_buff`, and two
or three system calls. That is fine for a lab and painful at a gigabit.
Module 9 covers the ways around it (memory-mapped packet rings, AF_XDP, XDP).

**Where real devices do it.** In a router with a switch chip, none of this
runs on the CPU. The chip learns and forwards in hardware, and the CPU sees
only frames addressed to the device itself or deliberately *trapped* to it
(spanning tree, IGMP, ARP for its own address). Linux models such chips with
DSA, the subject of module 15.

Two caveats for any userspace forwarder:

- **VLAN tags.** As lab 1.4 showed, a tag carried in `sk_buff` metadata is not
  in the bytes `recvfrom` returns. A forwarder that ignores `PACKET_AUXDATA`
  silently strips tags from everything it relays. miniswitch ignores VLANs;
  lab 2.3 does them properly, in the kernel.
- **Offloads.** With GRO or TSO active, `recvfrom` can return a "frame" far
  larger than the MTU (several TCP segments merged), and sending it back out
  fails with `EMSGSIZE`. Pings are unaffected. Lab 1.3 covered turning
  offloads off with `ethtool -K`.

## In the kernel and in C

The skeleton already has the parts module 1 taught:

- `open_port()` creates the socket with protocol **0**, then binds it with
  `sll_protocol = htons(ETH_P_ALL)`. A socket created with `ETH_P_ALL` starts
  receiving from *every* interface immediately; frames that arrive between
  `socket()` and `bind()` would sit in its queue and later be mistaken for
  frames from this port. Protocol 0 means "nothing until bound".
- It then joins `PACKET_MR_PROMISC`. On veth this changes nothing (no hardware
  filter), but on a real NIC a switch port that is not promiscuous only ever
  receives frames addressed to itself.
- `main()` runs the `poll()` loop and calls `handle_frame()` with the ingress
  port index, the frame, and `sll_pkttype`.
- `stdout` is set line-buffered. Redirected to a file or pipe it would
  otherwise be fully buffered, and your log lines would be lost when the
  program is killed.

You write three functions: `fdb_learn()`, `fdb_lookup()` and `handle_frame()`.
Compare your result with `br_fdb_update()` and `br_handle_frame_finish()`
afterwards; the structure is the same.

## Lab

```
            sw1  (no bridge: your program is the switch)
        +---------------------+
        |  p1     p2     p3   |
        +---+------+------+---+
            |      |      |
           h1     h2     h3
       10.2.2.1  .2     .3      /24
```

1. Read `miniswitch.c` in this directory. Build it with `make`; it compiles
   and exits with "not implemented" on the first frame.
2. Implement `fdb_lookup()` and `fdb_learn()`. Entries older than `FDB_AGE`
   seconds must be treated as absent. `fdb_learn()` must print exactly
   `learned <mac> on <port>` for a new address and
   `moved <mac> from <port> to <port>` when an address changes port.
3. Implement `handle_frame()` following the pseudocode above.
4. Run it from this directory:
   `sudo ip netns exec sw1 ./bin/miniswitch p1 p2 p3`, and ping between the
   hosts. Watch the `learned` lines appear.
5. Repeat lab 2.1's observation: tcpdump on h3 while h1 pings h2. You should
   see the ARP request and nothing else.
6. Stop your switch and confirm the pings stop too.

Then run `netlab check`. It builds and starts your switch itself, so stop your
own copy first.

## Review questions

<details><summary>Why must a switch never send a frame back out the port it arrived on?</summary>

Everything on that segment already received the frame. Sending it back
duplicates it, and if the device on the other end is another switch, the two
bounce it between them indefinitely.
</details>

<details><summary>A frame arrives on p1 whose destination is in the table as living on p1. When does this happen, and what is the right action?</summary>

When p1 leads to a shared segment (a hub or another switch) with several
hosts behind it, and two of them talk to each other. The destination has
already seen the frame, so the switch drops it. This is "filtering".
</details>

<details><summary>Your switch learns from source addresses. Why is a source MAC with the group bit set dropped instead of learned?</summary>

A group (multicast or broadcast) address is never a valid source. If you
learned `ff:ff:ff:ff:ff:ff` on a port, every later broadcast would be
"known" and sent to that one port only. The kernel bridge drops such frames
in `br_handle_frame` for the same reason.
</details>

<details><summary>You split miniswitch into a receive socket and a transmit socket per port and it melts down. Why did one socket per port work?</summary>

The kernel does not deliver an outgoing frame to the socket that sent it, but
it does deliver it to every other packet socket on that interface. With two
sockets, the receive socket sees each frame the transmit socket sends, as
`PACKET_OUTGOING`. Without the `sll_pkttype` check that is re-forwarded, sent
again, seen again, and so on.
</details>

## Going deeper

- `man 7 packet` (`PACKET_OUTGOING`, `PACKET_IGNORE_OUTGOING`, `PACKET_MR_PROMISC`)
- `net/core/dev.c`: `dev_queue_xmit_nit`, `skb_loop_sk`
- `net/bridge/br_input.c`, `net/bridge/br_fdb.c`, to compare with your code
