# 2.1 Learning, flooding and the forwarding table

## Why this matters

Almost every embedded network device contains a switch: the LAN ports of a
router, the `br-lan` that joins Ethernet to WiFi, the virtual switch a
hypervisor gives its guests. They all run the same three-step algorithm, and
on Linux-based devices it is usually this exact code. Knowing it precisely is
what lets you answer "which ports can see this frame?", which is the question
behind sniffing, MAC flooding and most layer-2 isolation bugs.

## Concepts

A switch (IEEE calls it a **bridge**; same thing) handles each frame like this:

1. **Learn.** Note the frame's *source* MAC and the port it arrived on in the
   **forwarding database (FDB)**. "MAC X lives behind port N."
2. **Look up** the *destination* MAC in the FDB.
3. Then one of:
   - **Forward**: destination known on another port, send it there only.
   - **Filter**: destination known on the port it arrived on, drop it.
   - **Flood**: send out every port except the one it arrived on. This happens
     for broadcast (`ff:ff:ff:ff:ff:ff`), for multicast (until module 7 adds
     snooping), and for **unknown unicast**, a destination not in the FDB.

Nothing is configured; the table fills itself from traffic. A host that has
never transmitted is unknown, so the first frame *to* it is flooded.

Learned entries **age out** (300 seconds on Linux by default) unless refreshed
by another frame from that source. Ageing is what lets a host move to another
port: its old entry dies, or is overwritten the moment it transmits from the
new port.

A bridge that learns nothing floods everything, which makes it a hub. Lab
1.3's hub was built that way.

**Reading `bridge fdb show br br0`:**

```
02:00:00:00:01:01 dev p1 master br0 permanent     the port's own MAC
02:00:00:00:02:00 dev p1 master br0               learned: h1 is behind p1
02:00:00:00:99:99 dev p3 master br0 static        added by hand, never ages
```

- `permanent` entries are the bridge's and its ports' own addresses. A frame
  addressed to one of them is for *this machine*: it is delivered up to the
  host's IP stack through the `br0` interface instead of being forwarded.
- No keyword means dynamically learned. `bridge -s fdb show` adds
  `used N/M`; M is seconds since the entry was last refreshed.
- `master` means "an entry in the bridge's FDB". Lines marked `self` belong to
  the port device's own address filter and are not forwarding state.
- You will see most permanent lines twice, once with `vlan 1`. Ignore that
  until lab 2.3.

`br0` itself behaves like one more port, the one that leads to the host's own
stack. That is why an IP address for the device goes on `br0`, never on an
enslaved port: once a port is enslaved, the bridge takes every frame it
receives, and the port's own IP configuration stops working.

**Security: MAC flooding.** The FDB is finite. Hardware switches hold a few
thousand entries in a fixed table (often called the CAM table). An attacker
who sends frames from thousands of random source MACs fills it, real hosts can
no longer be learned, their traffic becomes unknown unicast, and it is flooded
to every port including the attacker's. The defence is a per-port limit on
learned addresses ("port security").

**Port mirroring** is the legitimate way to watch a switch port. On Linux it is
a traffic-control action, independent of the bridge:
`tc qdisc add dev p1 clsact` then
`tc filter add dev p1 ingress matchall action mirred egress mirror dev p3`.

## In the kernel and in C

The bridge is `net/bridge/`.

- Enslaving a port (`br_add_if`) allocates a `struct net_bridge_port`, puts the
  port device into promiscuous mode, and registers `br_handle_frame` as the
  device's **rx_handler**. An rx_handler runs in `__netif_receive_skb_core`
  after the packet-socket taps and before protocol handlers such as IP. So
  tcpdump on a port still sees everything, and the port's IP stack sees nothing.
- `br_handle_frame_finish` is the algorithm above: `br_fdb_update()` learns the
  source, `br_fdb_find_rcu()` looks up the destination, then `br_forward()`,
  `br_flood()` or `br_pass_frame_up()` (for local entries).
- The table is an rhashtable of `struct net_bridge_fdb_entry`, keyed by
  `struct net_bridge_fdb_key { mac_addr addr; u16 vlan_id; }`, each pointing at
  a `net_bridge_port` (NULL means the bridge itself).
- Userspace reaches the FDB over rtnetlink using the *neighbour* messages:
  `RTM_NEWNEIGH` / `RTM_DELNEIGH` / `RTM_GETNEIGH` with a `struct ndmsg` whose
  `ndm_family` is `AF_BRIDGE` (7). `ndm_state` carries `NUD_PERMANENT` (0x80),
  `NUD_NOARP` (0x40, shown as `static`) or `NUD_REACHABLE` (0x02, learned);
  `ndm_flags` carries `NTF_SELF` (0x02) / `NTF_MASTER` (0x04).
- Older firmware uses `brctl`, which speaks ioctls instead: `SIOCBRADDBR`
  (0x89a0), `SIOCBRDELBR` (0x89a1), `SIOCBRADDIF` (0x89a2), `SIOCBRDELIF`
  (0x89a3). Those constants in a binary mean it is building a bridge.

## Lab

```
            sw1  (ports exist, nothing joins them yet)
        +---------------------+
        |  p1     p2     p3   |
        +---+------+------+---+
            |      |      |
           h1     h2     h3
       10.2.1.1  .2     .3      /24
```

1. `netlab sh h1 ping -c 1 10.2.1.2` fails. Look at `netlab sh sw1 ip link`
   and explain why three interfaces in one namespace do not forward to each other.
2. In `sw1`, create a bridge `br0`, enslave `p1`, `p2` and `p3`, and bring
   `br0` up (`ip link add name br0 type bridge`, `ip link set dev p1 master br0`).
3. Before any traffic, read `bridge fdb show br br0`. Account for every line.
4. Run `tcpdump -l -i eth0 -n -e` on **h3**. Flush h1's neighbour cache
   (`ip neigh flush dev eth0`) and ping h2 from h1 once. Predict first: which
   of the four frames (ARP request, ARP reply, echo request, echo reply) will
   h3 see?
5. Read the FDB again and find h1 and h2. Try `bridge monitor fdb` in a spare
   terminal while you ping from h3.
6. Shorten ageing to 10 seconds: `ip link set dev br0 type bridge ageing_time 1000`
   (the unit is 1/100 s; check with `ip -d link show br0`). Stop all pings and
   watch `bridge fdb show br br0 dynamic` until it is empty.
7. With the table empty and tcpdump still running on h3, send one more ping
   from h1 to h2 **without** flushing h1's neighbour cache. h3 sees the echo
   request but not the reply. Explain both halves.
8. Add a static entry for a made-up address:
   `bridge fdb add 02:00:00:00:99:99 dev p3 master static`. Confirm it
   survives ageing, then delete it. Restore `ageing_time 30000`.

Then run `netlab check`.

## Review questions

<details><summary>In task 7, why did h3 see the request but not the reply?</summary>

The FDB was empty, so the request (unicast to h2's MAC, still cached by h1)
was unknown unicast and was flooded. That same frame taught the bridge where
h1 is, so the reply to h1's MAC was a known unicast and went to p1 only.
</details>

<details><summary>h3 received a frame addressed to h2's MAC. What did h3's kernel do with it?</summary>

`eth_type_trans` marked it `PACKET_OTHERHOST` because the destination MAC is
not h3's. Packet sockets (tcpdump) still get it; `ip_rcv` drops it. On a real
NIC the hardware filter would usually discard it before the kernel saw it,
unless the NIC is promiscuous (lab 1.3).
</details>

<details><summary>Can an attacker on p3 receive h2's traffic by sending frames with h2's source MAC?</summary>

Yes. Learning trusts the source address, so the bridge moves h2's entry to p3
and forwards h2's traffic there until h2 transmits again and moves it back.
The two then race. This is MAC spoofing; unlike ARP spoofing it attacks the
switch's table, not the hosts' caches. Note that on Linux even a `static`
entry is moved by learning; only an entry added with `sticky` is pinned.
</details>

<details><summary>You enslave eth0, which holds the device's IP address, into a new bridge over SSH. What happens?</summary>

The session dies. Frames arriving on eth0 now go to the bridge's rx_handler
and are delivered through `br0`, which has no address. The address (and the
routes that go with it) must move to `br0`.
</details>

## Going deeper

- `man 8 bridge`, `man 8 ip-link` (section "Bridge Type Support")
- `net/bridge/br_input.c` (`br_handle_frame`, `br_handle_frame_finish`),
  `br_fdb.c`, `br_forward.c`, `br_if.c`
- IEEE 802.1D-2004, clause 7 (the forwarding process)
