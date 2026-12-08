# 1.4 802.1Q VLAN tags

## Why this matters

VLANs are how one cable, and one switch chip, carry several separate networks.
On embedded devices they are everywhere: the single CPU port of a router SoC
separates WAN from LAN with tags, ISPs deliver internet, voice and TV on
different VLAN IDs of one line, and management interfaces hide on a VLAN of
their own. If you cannot see or produce tagged frames you are blind to half of
what such a device does. VLANs are also routinely mistaken for a security
boundary, so it helps to know exactly how thin the mechanism is.

## Concepts

**The tag.** 802.1Q inserts four bytes between the source MAC and the original
EtherType:

```
 dst MAC (6) | src MAC (6) | 81 00 | TCI (2) | original EtherType (2) | payload ...
                             TPID    |
                                     +-- PCP (3 bits) | DEI (1 bit) | VID (12 bits)
```

| Field | Bits | Meaning |
|---|---|---|
| TPID | 16 | `0x8100`: sits where the EtherType was and says "a tag follows" |
| PCP | 3 | priority 0-7 (802.1p), used for QoS |
| DEI | 1 | drop eligible |
| VID | 12 | VLAN ID. 0 means "no VLAN, priority only"; 4095 is reserved; 1-4094 are usable |

A tagged frame is four bytes longer: up to 1518 in a capture and 1522 on the
wire for a 1500-byte MTU. Equipment that does not expect tags may drop
full-size tagged frames as oversized ("baby giants").

**Access and trunk ports.** A switch port is configured one of two ways:

- **Access**: frames on the cable are untagged. The switch assigns the port's
  VLAN on ingress and strips the tag on egress. The attached device does not
  know VLANs exist.
- **Trunk**: frames are tagged, so several VLANs share the cable. One VLAN may
  be the **native** (or untagged) VLAN of the trunk, sent and accepted without
  a tag.

In this lab the direct cable between h1 and h2 is a trunk and both hosts tag
their own frames.

**QinQ.** 802.1ad stacks two tags so a provider can carry customers' VLANs
inside its own. The outer "service" tag uses TPID `0x88a8`; the inner
"customer" tag stays `0x8100`.

**Security note: VLAN hopping.** Separation holds only if every switch port is
configured strictly. The classic failure is double tagging: an attacker on a
port whose VLAN equals a trunk's native VLAN sends a frame with two tags. The
first switch strips the outer tag as it would for any native-VLAN frame and
forwards the rest down the trunk, where the inner tag is now the one the next
switch acts on. The frame arrives in a VLAN the attacker is not a member of.
It is one-way, and the fix is configuration (never use the native VLAN for
user ports), but it shows that a VLAN is a label honoured by convention, not
an enforced boundary.

## In the kernel and in C

On Linux a VLAN is a separate `net_device` stacked on a real one:

```
ip link add link eth0 name eth0.10 type vlan id 10
```

The name is only a convention. Transmitting on `eth0.10` tags the frame and
passes it to `eth0` (`vlan_dev_hard_start_xmit()`); tagged frames arriving on
`eth0` are re-delivered as if received on `eth0.10` (`vlan_do_receive()`).
`eth0.10` inherits the parent's MAC and MTU.

The header types are in `<linux/if_vlan.h>`:

```c
struct vlan_hdr {
    __be16 h_vlan_TCI;                 /* PCP | DEI | VID */
    __be16 h_vlan_encapsulated_proto;  /* the original EtherType */
};
#define VLAN_VID_MASK   0x0fff
#define VLAN_PRIO_SHIFT 13
```

In a decompiler, `& 0xfff` and `>> 13` applied to a 16-bit field right after a
compare with `0x8100` (or `0x0081` before byte-swapping) is VLAN parsing.

**The gotcha: the tag is usually not in the packet data.** The kernel keeps
the tag out of band, in `skb->vlan_tci` and `skb->vlan_proto`
("VLAN acceleration"). NICs with VLAN offload deliver it that way, veth passes
it that way, and for everything else `__netif_receive_skb_core()` calls
`skb_vlan_untag()` to move an in-band tag into the metadata *before* any tap
runs. The consequence:

- A raw `AF_PACKET` socket reading a tagged frame gets bytes with **no tag in
  them**: EtherType `0x0800`, four bytes shorter than what was on the wire.
- The tag is offered separately. Enable `PACKET_AUXDATA` and read with
  `recvmsg()`; a control message carries a `struct tpacket_auxdata` whose
  `tp_status` has `TP_STATUS_VLAN_VALID` set and whose `tp_vlan_tci` and
  `tp_vlan_tpid` hold the tag. `lib/netlab/sniff.py` in this repo does exactly
  that in about ten lines.
- libpcap reads the auxdata and splices the tag back in, which is why tcpdump
  shows `vlan 10` and the full length. A hand-written sniffer that skips this
  step silently reports tagged traffic as untagged. Vendor daemons get this
  wrong often.

## Lab

```
   h1 eth0 ============== trunk ============== eth0 h2
      eth0.10  10.1.10.1/24                       eth0.10  10.1.10.2/24
      eth0.20  10.1.20.1/24                       eth0.20  10.1.20.2/24
```

`netlab up 1.4` gives you the cable and nothing else: `eth0` has no address.

1. On both hosts create `eth0.10` (VLAN 10) and `eth0.20` (VLAN 20), give them
   the addresses above, and bring them up.
2. `ip -d link show eth0.10`: find the VLAN protocol and ID. Compare its MAC
   and MTU with `eth0`.
3. **Predict**, then check with two tcpdumps on h2 while h1 pings
   `10.1.10.2`: what does `tcpdump -l -i eth0 -n -e` show for the echo request
   (EtherType, length), and what does `tcpdump -l -i eth0.10 -n -e` show?
4. Watch `eth0.20` on h2 during the same ping. What arrives there?
5. Run your lab 1.2 sniffer on h2's `eth0` during a VLAN 10 ping
   (`netlab sh h2 labs/01-ethernet/02-sniffer/bin/sniff eth0`). Compare its
   EtherType and length with tcpdump's on the same interface and explain the
   difference.
6. Optional: teach your sniffer to print the VLAN ID using `PACKET_AUXDATA`
   and `recvmsg()`.

Then run `netlab check`.

## Review questions

<details><summary>Your packet-socket sniffer on eth0 prints 0x0800 len 98 for a ping that tcpdump shows as 802.1Q, length 102. Which is right?</summary>

Both describe the same frame. On the wire it was 102 bytes with a tag. The
kernel moved the tag into `skb` metadata before your socket saw it; tcpdump
put it back using `PACKET_AUXDATA`, and your sniffer did not.
</details>

<details><summary>A frame arrives with TCI 0xa00a. Decode it.</summary>

`0xa00a` is `1010 0000 0000 1010`: PCP 5, DEI 0, VID 10.
</details>

<details><summary>A device sends frames tagged with VID 0. Which VLAN are they in?</summary>

None. VID 0 is a priority tag: the sender only wants to carry a PCP value.
The receiver treats the frame as untagged, so on a switch it lands in the
port's own (native) VLAN.
</details>

<details><summary>Two hosts are on the same switch in different VLANs, with addresses in the same IP subnet. Can they ping each other?</summary>

No. Each host's ARP request is flooded only within its own VLAN, so neither
ever learns the other's MAC. Crossing VLANs needs a router with a leg in each
(or a misconfiguration such as the double-tagging case above).
</details>

<details><summary>What MTU does eth0.10 get by default, and what does that imply for eth0's largest frame?</summary>

1500, inherited from `eth0`. A full-size packet on `eth0.10` therefore leaves
`eth0` as a 1518-byte frame (1522 with FCS). Ethernet hardware and drivers
allow for the tag on top of the configured MTU; tunnels, later in the course,
are not so forgiving.
</details>

## Going deeper

- `man 8 ip-link` (the `vlan` type: `id`, `protocol 802.1ad`, `egress-qos-map`)
- `net/8021q/vlan_dev.c`, `net/8021q/vlan_core.c` (`vlan_do_receive()`)
- `net/core/skbuff.c`: `skb_vlan_untag()`; `include/linux/if_vlan.h`: `__vlan_hwaccel_put_tag()`
- `net/packet/af_packet.c`: where `PACKET_AUXDATA` is filled in (`packet_recvmsg()`)
- IEEE 802.1Q clause 9 (tag format)
