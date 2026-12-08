# 10.4 Bonding: active-backup and LACP

## Why this matters

A server with one cable has a single point of failure that costs a few
euros to remove: plug in a second cable. But two interfaces with two
addresses do not help by themselves; connections are bound to an
address, and when its interface dies they die with it. **Bonding**
(link aggregation, "teaming", "port channel", "LAG") makes several
physical interfaces look like one: one interface, one MAC address, one
IP address, surviving the loss of a member.

You will meet it on every server with redundant uplinks, on NAS boxes
and switches, and in the uplink configuration of embedded gateways.
It is also a reliable source of confusion: a bond that "works" but only
ever uses one link, a failover that takes ninety seconds, a switch that
blocks a port because two ports claim the same MAC. All of that follows
from two questions the lab makes concrete: how does the bond know a
link is dead, and how is a packet assigned to a link.

## Concepts

**The bond device.** `bond0` is a virtual interface; the physical
interfaces are enslaved to it and lose their own role. Addresses and
routes go on bond0. All slaves take on the bond's MAC address (by
default that of the first slave added), so whichever link a frame leaves
by, it has the same source address.

**Modes.** The mode decides how transmissions are spread and what the
switch must know:

| Mode | Transmit | Switch side | Gives |
|---|---|---|---|
| `active-backup` (1) | on one slave only; the others wait | nothing; ports may even be on different switches | redundancy |
| `802.3ad` (4) | per flow, over all links in the aggregate | the same ports configured as an LACP aggregate | redundancy and capacity |
| `balance-xor` (2) | per flow, by hash | static aggregate ("mode on") | as 802.3ad, without negotiation |
| `balance-rr` (0) | packet by packet, round robin | static aggregate | throughput for one flow, at the price of reordering |
| `broadcast` (3) | every packet on every slave | special cases | |
| `balance-tlb` (5), `balance-alb` (6) | load balancing by tricks with MAC addresses and ARP | nothing | capacity without switch support |

Two of these cover nearly everything in practice.

**active-backup.** One slave is active. The switch sees the bond's MAC
on that port only, because the backup slave never transmits (and frames
arriving on it are discarded). When the active slave fails, the bond
makes another one active and sends a **gratuitous ARP** out of it: a
broadcast with the bond's own addresses, whose only purpose is to make
the switch move its forwarding entry for that MAC to the new port. Until
that frame, the switch would keep sending to the dead port.

**How a dead link is noticed.** The bond does not find out by itself.

- *MII monitoring* (`miimon 100`): check each slave's carrier every 100
  ms. Cheap and fast, but it only sees the first hop: a cable pulled
  behind the next switch is invisible.
- *ARP monitoring* (`arp_interval`, `arp_ip_target`): send ARP requests
  to given addresses through the slaves and expect traffic back. Tests
  the path, not just the plug.

With neither configured the bond does no monitoring at all and never
fails over.

**802.3ad and LACP.** Here both ends must agree, and they negotiate with
the Link Aggregation Control Protocol. Each end sends **LACPDUs** on
every member link: frames to the multicast address 01:80:c2:00:00:02
with EtherType 0x8809, carrying the sender's system ID (priority and
MAC), a key that identifies which of its ports may be aggregated
together, the port number, and state flags (in sync, collecting,
distributing). Links whose partner reports the same system and key form
one aggregate. A link on which LACPDUs stop arriving is taken out: after
three missed intervals, which is 3 seconds at `lacp_rate fast` and 90
seconds at the default slow rate.

That destination address is in the range a bridge never forwards
(module 2). LACP is strictly between two directly connected devices; a
plain switch in between swallows the frames and no aggregate forms.

**Which link does a packet take.** In 802.3ad and balance-xor the bond
computes a hash and takes it modulo the number of active links. What
goes into the hash is the `xmit_hash_policy`:

| Policy | Hash over | Consequence |
|---|---|---|
| `layer2` (default) | source and destination MAC | all traffic between two given hosts, or to one gateway, uses one link |
| `layer2+3` | plus IP addresses | spread per pair of hosts |
| `layer3+4` | IP addresses and ports | spread per connection |

All packets of one flow hash to the same link, deliberately: spreading
them would reorder them. So a second cable does not make one TCP
connection faster. An aggregate adds capacity for many flows, and each
end chooses its own policy for its own transmissions; the two directions
of a connection may use different links.

## In the kernel and in C

- `drivers/net/bonding/`. `bond_enslave()` in `bond_main.c` sets the
  slave's MAC address to the bond's (saving the original as the
  "permanent" address), registers `bond_handle_frame()` as the slave's
  rx_handler (the hook macvlan and bridges also use, lab 10.3), and
  marks it active or backup. Received frames get `skb->dev` rewritten to
  the bond device; on an inactive slave of an active-backup bond they
  are dropped, apart from what the monitors need.
- Transmit is `bond_start_xmit()`, which switches on the mode:
  `bond_xmit_activebackup()`, `bond_3ad_xor_xmit()`,
  `bond_xmit_roundrobin()`, and so on. The 802.3ad and xor paths call
  `bond_xmit_hash()`, which uses the flow dissector to pick the fields
  the policy names.
- Monitoring runs from delayed work: `bond_mii_monitor()` every
  `miimon` ms calls `bond_miimon_inspect()` and
  `bond_miimon_commit()`; a change of active slave goes through
  `bond_change_active_slave()`, which triggers the gratuitous ARPs
  (`num_grat_arp`, default 1) via a `NETDEV_NOTIFY_PEERS` notification.
  `updelay` and `downdelay` debounce a flapping link.
- LACP is `bond_3ad.c`: `bond_3ad_lacpdu_recv()` for incoming frames and
  `bond_3ad_state_machine_handler()`, which runs the standard's receive,
  periodic, mux and transmit machines per port. The frame is a
  `struct lacpdu`: subtype 1, version, then TLVs for actor, partner and
  collector information, 110 bytes in all.
- State is readable in `/proc/net/bonding/bond0` and, one value per
  file, in `/sys/class/net/bond0/bonding/` (`mode`, `slaves`,
  `active_slave`, `mii_status`, `ad_partner_mac`, `ad_num_ports`,
  `xmit_hash_policy`). For active-backup the proc file looks like:

  ```
  Bonding Mode: fault-tolerance (active-backup)
  Currently Active Slave: eth0
  MII Status: up
  MII Polling Interval (ms): 100

  Slave Interface: eth0
  MII Status: up
  Permanent HW addr: ...
  ```

  and for 802.3ad it adds `Transmit Hash Policy: layer2 (0)`,
  `LACP rate: fast`, an "Active Aggregator Info" block with
  `Number of ports: 2` and `Partner Mac Address`, and per slave the
  actor's and partner's `port state`. State 63 (0x3f) is: LACP
  activity, short timeout, aggregatable, in sync, collecting,
  distributing. A partner MAC of all zeroes means no LACPDU has been
  received: the other end is not speaking LACP.
- Configuration is netlink (`IFLA_INFO_KIND "bond"`, attributes
  `IFLA_BOND_MODE`, `IFLA_BOND_MIIMON`, `IFLA_BOND_AD_LACP_RATE`, ...)
  or writes to the sysfs files. The mode can only be changed while the
  bond has no slaves.
- In firmware: `bonding` loaded with parameters (`modprobe bonding
  mode=4 miimon=100`), writes to `/sys/class/net/bond0/bonding/`, or
  the string `+eth0` written to `.../bonding/slaves`. A capture on a
  device's uplink that shows frames to 01:80:c2:00:00:02 with EtherType
  0x8809 once a second or every thirty tells you the port is, or wants
  to be, part of an aggregate, and the LACPDU gives you the partner's
  system MAC.

## Lab

```
 part 1:   h1 eth0 ---- p1 +-----+
                           | sw1 | p3 ---- h2 10.10.5.2
           h1 eth1 ---- p2 +-----+

 part 2:   a eth0 ---- eth0 b
           a eth1 ---- eth1 b
```

sw1 is a plain bridge. a and b are two servers with two cables between
them. Nothing is configured on h1, a or b yet.

1. **active-backup.** On h1, create `bond0` in mode active-backup with
   `miimon 100`, enslave eth0 and eth1, give bond0 10.10.5.1/24 and
   bring it up. Set the mode when you create the bond, and take each
   interface down before enslaving it: the bond is about to change its
   MAC address.
2. Read `/proc/net/bonding/bond0`. Which slave is active? Compare the
   MAC addresses of eth0, eth1 and bond0 in `ip -br link`, and the
   "Permanent HW addr" lines.
3. On sw1, `bridge fdb show br br0`: on which port has the switch
   learned h1's MAC? Capture on p1 and p2 during a ping from h1 to h2:
   what travels on the backup link?
4. Start `ping -i 0.1 10.10.5.2` on h1 and a capture on sw1's p2. Pull
   the active cable from the switch side
   (`netlab sh sw1 ip link set p1 down`). How many pings are lost? What
   is the first frame h1 sends on eth1, and what does it do to the
   switch's table? Plug the cable back in: does the bond switch back?
   (See the `primary` option.)
5. Recreate the bond without `miimon` and repeat step 4. Then restore
   the working bond.
6. **802.3ad.** On a and on b, create bond0 in mode 802.3ad with
   `miimon 100 lacp_rate fast`, enslave both interfaces, addresses
   10.10.6.1/24 and 10.10.6.2/24.
7. Capture on a's eth0 (`tcpdump -l -i eth0 -e -vv ether proto 0x8809`): how often
   are LACPDUs sent, to which address, and what do actor and partner
   fields contain? Find the same facts in `/proc/net/bonding/bond0`.
8. Which link do pings from a to b use? Check the counters
   (`ip -s link show eth0`, `eth1`). Open several TCP or UDP flows with
   different ports: still one link. Why? Change `xmit_hash_policy` to
   `layer3+4` on a
   (`echo layer3+4 > /sys/class/net/bond0/bonding/xmit_hash_policy`,
   or recreate the bond with `xmit_hash_policy layer3+4`) and look
   again.
9. Take one of b's interfaces down during a ping. Then set it up again
   and watch the aggregate re-form in the proc file.
10. For the last question of the check: what would happen if h1's two
    ports on sw1 were used for an 802.3ad bond?

Then run `netlab check`.

## Review questions

<details><summary>A server has an active-backup bond to two switches. A cable between one switch and the core is cut. The server's link lights stay on, and half an hour later someone notices it is unreachable. What went wrong and what would have prevented it?</summary>

The bond used MII monitoring, which checks the carrier of the server's
own links. Both were up, so the bond kept using the active slave, whose
switch had lost its uplink: frames went into a switch that could not
deliver them. ARP monitoring (`arp_interval` with an `arp_ip_target`
beyond the switches, such as the gateway) tests the path and would have
failed over. On the switch side, features that take the server-facing
ports down when the uplink is lost ("link state tracking") turn the
path failure into a carrier loss that MII monitoring can see.
</details>

<details><summary>Two servers are connected by a four-link 802.3ad bond, and a file copy between them still runs at the speed of one link, with three links idle. Explain, and say what can and cannot be changed.</summary>

The hash that picks a link is computed per flow, and with the default
`layer2` policy only from the two MAC addresses, which are always the
same between two hosts: every packet takes the same link. Changing to
`layer3+4` spreads different connections over the links, so several
parallel copies would use several links. A single TCP connection always
stays on one link, in any policy, because spreading its packets would
reorder them. Only balance-rr does that, and TCP then spends its time
on reordering.
</details>

<details><summary>Why does an active-backup bond send a gratuitous ARP after a failover, when its MAC and IP addresses have not changed?</summary>

For the switches, not for the hosts. A switch forwards by the port on
which it last saw a source MAC. Before the failover that was the old
active slave's port, and since the server's address did not change,
nothing tells the switch that the address has moved until a frame with
that source MAC arrives on the new port. The gratuitous ARP is a
broadcast, so it reaches every switch in the segment and updates all of
their tables at once. Without it, traffic to the server would be sent
to the dead port until the entry aged out or the server happened to
transmit.
</details>

<details><summary>An 802.3ad bond shows a partner MAC address of 00:00:00:00:00:00 and only one active slave. What does that tell you about the other end?</summary>

No LACPDUs are being received: the other end is not running LACP on
those ports (they are plain access ports, or a static aggregate), or
something in between is discarding the frames, as any standards-following
bridge does with that destination address. Without a partner, the bond
cannot know that the links lead to the same device, so it does not
aggregate them; Linux then uses a single port. The fix is on the switch:
configure the ports as an LACP port channel (active or passive mode).
</details>

<details><summary>Two interfaces of a host are plugged into the same switch and both are given the same MAC address by a bond in balance-rr mode. The switch has no aggregate configured. What does the switch see, and what happens to traffic towards the host?</summary>

Frames with the same source MAC arriving alternately on two ports. The
switch re-learns the address on each frame ("MAC flapping", which many
switches log and some treat as a loop and block). Traffic towards the
host is sent to whichever port was learned last, so it arrives on a
random one of the two, and anything the switch floods comes back to the
host on the other port. That is why the transmit-spreading modes need
the switch to know the ports form one aggregate, and why active-backup,
which transmits on one port only, does not.
</details>

## Going deeper

- `Documentation/networking/bonding.rst`: long, old and still the
  reference; every option, and the switch-side requirements per mode
- IEEE 802.1AX (formerly 802.3ad): the LACP state machines
- `drivers/net/bonding/bond_main.c`, `bond_3ad.c`
- `man 8 ip-link`, "bond": `primary`, `primary_reselect`,
  `fail_over_mac`, `arp_validate`, `min_links`, `ad_select`
- The `team` driver and `teamd`: the same job with the state machines
  in user space
- MLAG / MC-LAG and EVPN multihoming: making two switches look like one
  LACP partner, so that an 802.3ad bond survives a switch failure
- Spanning tree (module 2): what protects the network when someone
  plugs both cables into a switch *without* a bond
