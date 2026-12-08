# 2.4 Loops and spanning tree

## Why this matters

A layer-2 loop is the fastest way to take a network down, and it takes one
cable: both ends plugged into the same switch, an Ethernet backhaul added
alongside a wireless mesh link, a second uplink "for redundancy". Many
consumer and embedded devices ship with spanning tree off, so they neither
prevent the loop nor survive it. On the other side, a device that *does*
speak spanning tree will reorganise the whole network on the say-so of
unauthenticated frames, which makes the protocol an attack surface. You
should be able to recognise a storm, explain it, and predict what spanning
tree will do about it.

## Concepts

**Why a loop is fatal.** An IP packet carries a TTL that routers decrement, so
a routing loop burns itself out. An Ethernet frame has no such field. Put
three switches in a triangle and send one broadcast: each switch floods it out
of every other port, so it travels round the triangle in both directions,
forever, at whatever rate the hardware can manage. This is a **broadcast
storm**. Its side effects:

- Every host receives the same frame continuously and must process it.
- The switches see the sender's source MAC arriving on different ports in
  turn, so its FDB entry **flaps**, and unicast traffic for it is sent the
  wrong way.
- One frame is enough to start it. Until that frame, a loop is silent.

**Spanning tree (STP, IEEE 802.1D)** lets switches keep redundant cables
plugged in while using only a loop-free subset of them. In outline:

1. Every bridge has a **bridge ID**: a 2-byte priority (default 32768, i.e.
   `8000` hex) followed by its MAC. The lowest ID in the network becomes the
   **root bridge**. Lower priority wins; the MAC breaks ties.
2. Every other bridge picks one **root port**: the port with the cheapest
   path to the root. Cost is per link, by speed.
3. Every link gets one **designated port**: the end belonging to the bridge
   that is closer to the root (ties go to the lower bridge ID).
4. Any port that is neither root nor designated is put in **blocking**
   state. It forwards nothing and learns nothing, but keeps listening.

The bridges coordinate with **BPDUs**, small frames sent every 2 seconds
("hello time") to the reserved multicast address `01:80:c2:00:00:00`. They
use 802.3 length framing with an LLC header (`42 42 03`), not an EtherType.
A bridge running STP never forwards a BPDU; it consumes them and sends its
own. (A Linux bridge with STP off floods them like any other multicast.)

A port coming up does not forward at once. It passes through **listening**
then **learning**, spending the **forward delay** (15 s by default) in each,
so 30 seconds before it carries traffic. That delay is deliberate: forwarding
too early on a port that should have blocked would create the very loop STP
exists to prevent.

**RSTP** (802.1w) replaces those timers with an explicit handshake between
neighbouring bridges and converges in about a second. Linux's in-kernel
implementation is classic STP only. RSTP and MSTP are done by a userspace
daemon (`mstpd`) that computes the topology and tells the kernel which state
to put each port in (`stp_state 2`).

**Security.** BPDUs are not authenticated. Anything that can send one with a
lower bridge ID becomes the root, and the tree reshapes itself so traffic
flows through or towards the attacker. Sending a stream of changing BPDUs
keeps the network permanently reconverging. The defences are per-port: **BPDU
guard** disables an access port the moment a BPDU arrives on it, and **root
guard** refuses to let a port become the path to the root. On Linux:
`bridge link set dev p1 guard on` and `root_block on`.

One more consequence of the reserved range: a standard bridge does not
forward anything addressed to `01:80:c2:00:00:0X`. That covers LLDP, LACP and
802.1X (EAPOL), which is why those protocols stop at the first switch unless
it is told otherwise (`group_fwd_mask` on Linux).

## In the kernel and in C

- `net/bridge/br_stp*.c`. `br_handle_frame` picks BPDUs out with its
  link-local address check and passes them up instead of forwarding them; the
  LLC layer then delivers them to `br_stp_rcv()`.
- Port state is `net_bridge_port->state`: `BR_STATE_DISABLED` 0,
  `BR_STATE_LISTENING` 1, `BR_STATE_LEARNING` 2, `BR_STATE_FORWARDING` 3,
  `BR_STATE_BLOCKING` 4. With STP off, ports go straight to forwarding.
- A bridge ID on the wire and in the kernel is 8 bytes:
  `struct bridge_id { unsigned char prio[2]; unsigned char addr[ETH_ALEN]; }`.
  sysfs prints it as `8000.020000000101`; `ip` and `bridge` print the same
  value as `8000.2:0:0:0:1:1`.
- The bridge takes its MAC from its ports (the lowest one) unless you set one
  explicitly, so adding a port can change the bridge ID and with it the root.
- Times are passed over netlink in 1/100 s. `forward_delay 200` is 2 seconds,
  whatever the man page says; confirm with `ip -d link show br0`.
- In the root namespace, enabling STP first tries to run `/sbin/bridge-stp`
  so a userspace daemon can take over. In other namespaces the kernel's own
  STP is always used.

## Lab

```
                    h1 10.2.4.1
                     |
                  +--p1--+
                  | sw1  |
                  +------+
              to-sw2    to-sw3
                /          \
          to-sw1            to-sw1
        +------+            +------+
   h2 --p1 sw2 | to-sw3  to-sw2 | sw3 p1-- h3
  .2    +------+ - - - - - - - -+------+   .3
                 (starts down)
```

Each switch has a bridge `br0` with **STP off**. The sw2-sw3 link is
administratively down at both ends, so there is no loop yet.

> **Warning.** Tasks 3 and 4 create a real broadcast storm. It will pin at
> least one CPU core until you take the link down again. Have the "down"
> command typed in a second terminal before you start, and do not leave it
> running.

1. Confirm all three hosts can ping each other. Note the packet counters on
   sw1: `ip -s link show to-sw2`.
2. Bring the third link up at both ends
   (`netlab sh sw2 ip link set to-sw3 up`, `netlab sh sw3 ip link set to-sw2 up`).
   Nothing happens. Why not?
3. Start `tcpdump -l -i eth0 -n -e` on h3. Flush h1's neighbour cache and ping
   h2 once from h1.
4. For about five seconds, observe: the same ARP request repeating in
   tcpdump, the counters from task 1 racing, and
   `bridge fdb show br br0 | grep 02:00:00:00:02:00` on sw1 changing port.
   Then stop it: `netlab sh sw2 ip link set to-sw3 down`.
5. With the link still down, enable STP on all three bridges with a short
   forward delay: `ip link set dev br0 type bridge stp_state 1 forward_delay 200`.
6. Read each bridge's ID: `cat /sys/class/net/br0/bridge/bridge_id`.
   **Predict** which bridge will be root and which single port will block.
7. Bring the sw2-sw3 link up again. Wait a few seconds, then check your
   prediction with `bridge link` on each switch and
   `cat /sys/class/net/br0/bridge/root_id`. The root is the bridge whose
   `root_id` equals its own `bridge_id`; it is also the only one with
   `root_port 0` in `ip -d link show br0`.
   Run `tcpdump -l -i to-sw1 -n -e stp` on sw2 to see BPDUs.

   Do not trust `designated_root` in `ip -d link show br0`. At least iproute2
   6.1 prints the bridge's own ID there, so every bridge appears to be the
   root. The per-port `designated_root` in `ip -d link show dev to-sw1` is
   correct.
8. Make sw3 the root: `ip link set dev br0 type bridge priority 4096` on sw3.
   Predict the new blocking port first, then look.
9. Take the sw1-sw2 link down and watch the blocked port take over; ping
   throughout. Bring it back up.

Then run `netlab check` (with all three links up and sw3 as root).

## Review questions

<details><summary>In task 2 the loop existed but nothing happened. Why?</summary>

A loop only multiplies flooded frames, and none had been sent. IPv6 is off in
these nodes, so nothing generates traffic on its own. On a real network the
storm starts within moments, because something is always broadcasting.
</details>

<details><summary>With default priorities, why was sw1 the root and why did sw3's port block?</summary>

All priorities were equal, so the lowest MAC won: sw1. sw2 and sw3 each reach
the root directly at the same cost. On the sw2-sw3 link, the designated port
belongs to the bridge with the lower ID, sw2. sw3's end is neither its root
port nor designated, so it blocks.
</details>

<details><summary>After sw3 became root, the blocking port moved. Where to, and why?</summary>

To sw2's `to-sw1`. sw1 and sw2 are now the two non-root bridges at equal
cost. On the link between them sw1 has the lower ID and is designated, so
sw2's end blocks.
</details>

<details><summary>An attacker on an access port sends BPDUs with priority 0. What do they gain, and what stops it?</summary>

They become the root bridge. Links are blocked and unblocked so that paths
lead towards them, which can pull traffic between other switches through the
attacker's port. BPDU guard on access ports stops it: a host has no business
sending BPDUs, so the port is shut down when one arrives.
</details>

<details><summary>Why does a blocking port still need to receive frames?</summary>

It must keep hearing BPDUs. If they stop (the designated bridge or the link
on the other path failed), the port's stored information ages out after "max
age" (20 s by default) and it moves towards forwarding to restore connectivity.
</details>

## Going deeper

- IEEE 802.1D-1998 clause 8 (classic STP); 802.1D-2004 clause 17 (RSTP)
- `net/bridge/br_stp.c`, `br_stp_bpdu.c`, `br_stp_if.c`
- `man 8 bridge` (`bridge link set ... guard`, `root_block`, `cost`, `priority`)
- mstpd: https://github.com/mstpd/mstpd
