# 2.3 VLAN-aware bridging

## Why this matters

VLANs are how one physical switch becomes several isolated ones, and on
embedded devices they are everywhere: WAN and LAN sharing one switch chip,
guest and IoT networks, an ISP's TV service on its own tag, a management
network that customers must not reach. That isolation is a security boundary
made entirely of per-port table entries. One wrong flag on one port joins two
networks, and nothing crashes to tell you. You need to be able to read those
tables and predict exactly where a frame can go.

## Concepts

Lab 1.4 covered the 802.1Q tag itself. This lab is about what a switch does
with it. With VLAN filtering on, every port has a **VLAN table**: the list of
VLAN IDs (VIDs) it is a member of, each with two optional flags.

**Ingress** (frame arrives on a port):

1. Classify. A tagged frame belongs to the VID in its tag. An untagged frame
   belongs to the port's **PVID** (port VLAN ID). If the port has no PVID,
   untagged frames are dropped.
2. Check membership. If that VID is not in the port's table, drop.
3. Learn and look up using **(MAC, VID)** as the key. Flooding goes only to
   ports that are members of that VID. This is the isolation: a broadcast in
   VLAN 10 never reaches a port that is only in VLAN 20.

**Egress** (frame leaves a port):

4. The port must be a member of the frame's VID, or it is not sent.
5. If the VID is flagged **untagged** on that port, the tag is removed.
   Otherwise the frame goes out tagged.

So the two flags do different jobs in different directions: `pvid` is an
*ingress* rule for untagged frames, `untagged` is an *egress* rule. Everything
else is convention built from them:

| Convention | Port's VLAN table |
|---|---|
| **Access port** in VLAN 10 (for an ordinary host) | `10 PVID Egress Untagged` |
| **Trunk port** carrying 10 and 20 (to another switch) | `10`, `20` (both tagged) |
| Trunk with a **native VLAN** 1 | `1 PVID Egress Untagged`, `10`, `20` |

The host on an access port never sees a tag and does not know VLANs exist.

`bridge vlan show` prints the tables:

```
port              vlan-id
p1                10 PVID Egress Untagged
p2                20 PVID Egress Untagged
trunk             10
                  20
br0               1 PVID Egress Untagged
```

Details that catch people out:

- Every new port starts as `1 PVID Egress Untagged` (the bridge's
  `default_pvid`). With filtering just switched on, all ports are therefore
  access ports in VLAN 1 and everything still works.
- With `vlan_filtering 0` the tables are ignored completely and tagged frames
  pass through untouched.
- `br0` itself has a table too (its entries are added with `self`). It governs
  what the host's own stack can reach: to give the switch an address in VLAN
  10 you need `bridge vlan add dev br0 vid 10 self` and then a VLAN interface
  on top (`ip link add link br0 name br0.10 type vlan id 10`).
- The FDB is now per VLAN: `bridge fdb show` gains a `vlan N` column, and the
  same MAC can sit on different ports in different VLANs.
- Hosts in different VLANs cannot talk at layer 2 at all, even with addresses
  in the same subnet. Traffic between VLANs has to be *routed* (module 5).

**Security: the native VLAN.** If a trunk has a native (untagged) VLAN that is
also used for access ports, an attacker on such an access port can send a
frame with two tags. The first switch accepts it as native-VLAN traffic and
sends it down the trunk with the outer tag stripped (native is untagged on
egress), so the next switch sees the inner tag and delivers the frame into the
victim VLAN. This is double-tagging VLAN hopping. It is one-way, and the fix
is to never use the native VLAN for hosts.

## In the kernel and in C

- `net/bridge/br_vlan.c`. Ingress is `br_allowed_ingress()`: it assigns the
  PVID to untagged frames and checks membership. Egress is
  `br_handle_vlan()`, which strips the tag when the entry has
  `BRIDGE_VLAN_INFO_UNTAGGED`.
- Inside the bridge the tag always lives in `sk_buff` metadata
  (`skb->vlan_tci`), never in the frame bytes. In-band tags are moved there on
  receive, before the bridge runs.
- Userspace configures this with `RTM_SETLINK` / `RTM_DELLINK` messages of
  family `AF_BRIDGE`, carrying in `IFLA_AF_SPEC` one or more
  `IFLA_BRIDGE_VLAN_INFO` attributes, each a

  ```c
  struct bridge_vlan_info {
      __u16 flags;    /* BRIDGE_VLAN_INFO_MASTER 1<<0, _PVID 1<<1, _UNTAGGED 1<<2 */
      __u16 vid;
  };
  ```

  A 4-byte attribute with flags `0x06` and vid `0x000a` is "VLAN 10, PVID,
  untagged": an access port.
- `vlan_filtering` itself is the bridge attribute `IFLA_BR_VLAN_FILTERING`.
- On a device with a switch chip these same netlink calls are translated by
  the DSA driver into writes to the chip's VLAN table. The semantics you learn
  here are the ones OpenWrt's `bridge-vlan` configuration exposes.

## Lab

```
           h1        h2                     h3        h4
       10.2.3.1     .2                     .3        .4       all /24
           |         |                      |         |
        +--p1--------p2--+              +--p1--------p2--+
        |      sw1       |              |      sw2       |
        +------trunk-----+              +------trunk-----+
                 |______________________________|
```

Both switches start with a bridge `br0` holding all three ports and VLAN
filtering **off**, so all four hosts can ping each other.

Goal: h1 and h3 in VLAN 10, h2 and h4 in VLAN 20, the trunk carrying both
tagged.

1. Confirm the starting point: h1 can ping h2, h3 and h4.
2. On both switches, turn filtering on:
   `ip link set dev br0 type bridge vlan_filtering 1`. Read
   `bridge vlan show` and explain why everything still pings.
3. Make `p1` an access port in VLAN 10 and `p2` an access port in VLAN 20, on
   both switches. You will need `bridge vlan del dev p1 vid 1` and
   `bridge vlan add dev p1 vid 10 pvid untagged`.
4. Before fixing the trunk, predict: can h1 ping h3 now? Test it.
5. Make `trunk` a member of VLANs 10 and 20, tagged, on both switches, and
   remove VLAN 1 from it.
6. Verify: h1 reaches h3, h2 reaches h4, and nothing crosses between the
   pairs. Run `tcpdump -l -i trunk -n -e` on sw1 during a ping and find the tag.
7. Run `bridge fdb show br br0` and find the `vlan` column.
8. h1 and h2 have addresses in the same subnet. From h1, ping h2 and watch
   h1's ARP requests go unanswered. Where exactly are they dropped?

Then run `netlab check`.

## Review questions

<details><summary>A port's table is "10 PVID" with no untagged flag. What does the attached host experience?</summary>

Its untagged frames are accepted into VLAN 10, but everything sent back to it
carries a VLAN 10 tag. An ordinary host has no VLAN 10 interface, so its
stack ignores those frames. Traffic flows one way only. Forgetting `untagged`
is a common mistake and looks like "ARP requests go out, nothing comes back".
</details>

<details><summary>Where are h1's ARP requests for h2 dropped in task 8?</summary>

They are not dropped on ingress: they are accepted into VLAN 10 and flooded,
but only to ports that are members of VLAN 10. That is the trunk, so the
request also reaches sw2 and h3. `p2` on either switch is not a member, so the
egress check never sends it there.
</details>

<details><summary>The trunk on sw1 has VLANs 10 and 20; on sw2 someone configured only 10. What breaks, and where is the frame lost?</summary>

VLAN 20 between the switches. sw1 sends h2's frames down the trunk tagged 20;
sw2's trunk port is not a member of VLAN 20, so the ingress check drops them.
VLAN 10 is unaffected, which is why this kind of fault can go unnoticed.
</details>

<details><summary>Why does a per-VLAN FDB matter for security, not just tidiness?</summary>

With one shared table, a host in VLAN 20 could send frames with the source MAC
of a host in VLAN 10 and move that address to its own port, disrupting or
capturing traffic across the VLAN boundary. Keying on (MAC, VID) keeps each
VLAN's learning separate. Some cheap switch chips do share one table
("shared VLAN learning"), and it is worth checking for.
</details>

## Going deeper

- `man 8 bridge` (the `vlan` object), IEEE 802.1Q clause 8.6 (forwarding process)
- `net/bridge/br_vlan.c`, `include/uapi/linux/if_bridge.h`
- `Documentation/networking/switchdev.rst` and `dsa/` for hardware offload
