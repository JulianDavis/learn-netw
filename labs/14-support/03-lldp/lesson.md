# 14.3 LLDP: what the neighbour on the cable says about itself

## Why this matters

Plug a cable between two devices and, within half a minute, each can tell
you what the other is: its name, its model and software version, which of
its ports the cable is in, its management address, and whether it is a
switch, a router, an access point or a phone. No addresses are configured,
no one logs in — the devices simply announce themselves, once a cable is
up, to a fixed multicast address that goes exactly one hop. This is LLDP,
and it is how network management systems draw topology maps and how a
switch tells a phone which VLAN to use.

For someone mapping a network from the inside, LLDP is a gift: one frame
from each neighbour, unauthenticated, listing the things you would
otherwise have to fingerprint. It is also a parser you write that eats
frames from a device you do not control — the same shape of problem as the
DNS parser, with its own history of length bugs. In this lab you build an
LLDP agent that announces one station and reads its neighbours, and a
machine on the other end sends it frames designed to break a careless one.

## Concepts

### One frame, one hop, a list of TLVs

An LLDP frame is plain Ethernet: EtherType **0x88cc**, destination
**01:80:c2:00:00:0e**. That address is special — it is one of the
"nearest bridge" group addresses that a conforming bridge **never
forwards**. So an LLDPDU travels exactly one link: what you hear came from
the device at the other end of your cable, not from somewhere across the
network. (A Linux bridge drops it by default; its `group_fwd_mask` can be
told to pass it, which the lab has you try.)

The payload is a sequence of **TLVs**. Each starts with a 16-bit header:
the top 7 bits are the **type**, the low 9 bits the **length** of the
value (0–511), then the value. Three TLVs are mandatory and must come
first, in this order, then any number of optional ones, then an End TLV:

| Type | Name | Value |
|---|---|---|
| 1 | Chassis ID | a subtype byte, then the ID (often the device's MAC) |
| 2 | Port ID | a subtype byte, then the ID (often the port name) |
| 3 | Time To Live | seconds the receiver may believe this (16 bits) |
| 4 | Port Description | text |
| 5 | System Name | text (the host name) |
| 6 | System Description | text (OS, version, model) |
| 7 | Capabilities | what the system is, and what is enabled (two 16-bit masks) |
| 8 | Management Address | an address to manage the device at |
| 127 | Organizationally Specific | a 3-byte OUI and a subtype, then vendor data |
| 0 | End | length 0 |

The **chassis ID and port ID together** identify a neighbour: a switch
with forty ports sends forty LLDPDUs, same chassis ID, different port ID,
and each is a distinct neighbour on whatever is plugged into that port.
Type 127 is the extension mechanism: IEEE 802.1 defines a port VLAN ID
under OUI `00-80-c2`, 802.3 defines link aggregation and power-over-
Ethernet TLVs, and vendors define their own. A receiver skips the ones it
does not understand — which is exactly what lets the standard grow without
breaking old agents.

### TTL and the shutdown frame

Each LLDPDU carries a TTL (the standard default is 120 s, from a 30 s
interval times a hold of 4). A neighbour is remembered until its TTL runs
out with no refresh. When an agent is going away cleanly it sends a
**shutdown LLDPDU** — the three mandatory TLVs with **TTL 0** and nothing
else — telling the neighbours to forget it now rather than wait out the
timer. Your agent sends one before it exits.

### What it gives away, and why none of it is trustworthy

Everything in an LLDPDU is a claim, sent in the clear, by whatever is on
the other end of the cable. There is no authentication. A real neighbour
leaks genuinely useful reconnaissance — the system description routinely
names the OS and exact firmware build, the management address says where to
attack the control plane — and a hostile neighbour can claim to be anything,
flood the neighbour table (which is why the table has a fixed size), or send
malformed frames to break the parser. The frames the lab sends you include
a TLV whose length runs past the end, a missing mandatory TLV, the
mandatory TLVs out of order, a management address that is not IPv4, a frame
with no End TLV, and a frame padded with zeros. A sound agent accepts the
well-formed ones (End TLV or not, padding or not) and discards the rest
without crashing.

## In the kernel and in C

LLDP is below IP, so it is an `AF_PACKET` socket:

```c
int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_LLDP));   /* 0x88cc */
struct sockaddr_ll sll = { .sll_family = AF_PACKET,
                           .sll_protocol = htons(ETH_P_LLDP),
                           .sll_ifindex = if_nametoindex("eth0") };
bind(fd, (struct sockaddr *)&sll, sizeof(sll));
```

Bound to the interface and protocol, the socket sends with a plain
`send()` and receives only 0x88cc frames on that interface. There is one
subtlety the lab makes you handle: `PACKET_ADD_MEMBERSHIP`.

```c
struct packet_mreq mreq = { .mr_ifindex = idx, .mr_type = PACKET_MR_MULTICAST,
                            .mr_alen = 6 };
memcpy(mreq.mr_address, "\x01\x80\xc2\x00\x00\x0e", 6);
setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
```

This adds the group address to the interface's hardware multicast filter.
You can watch it appear in `ip maddr show dev eth0` while the program runs.
On a veth device, which delivers everything, you would receive the frames
without it; on a real NIC the card filters out multicast groups nobody
joined, and without the membership the frames never reach you. Joining the
group is the portable, correct thing to do, and the lab checks that you do.

The parser is the heart of it. Walk the TLVs: read the 16-bit header, split
off type and length, and refuse the whole LLDPDU if a header or a value
runs past the end of the frame, if the first three TLVs are not chassis ID,
port ID, TTL in that order, or if one of those three appears again later.
Stop at the End TLV *or* at the end of the data (senders pad short frames
with zeros, so a frame can simply run out before an End TLV — that is
legal). Keep what you understand, skip what you do not. The neighbour table
is keyed on chassis-ID-plus-port-ID, has a fixed number of slots, and
expires entries by a monotonic deadline (`clock_gettime(CLOCK_MONOTONIC)`),
since a hostile neighbour will happily try to fill it.

In a disassembler an LLDP agent is recognisable from the constants: the
`htons(0x88cc)` in the socket call, the group address `01 80 c2 00 00 0e`
copied into a `packet_mreq`, and the TLV walk — a loop that reads two
bytes, shifts right by 9 and masks with `0x1ff`.

## Lab

`netlab up 14.3`. `h1` has two interfaces: `eth0` to a switch (`sw1`, a
bridge) that also has a camera and an access point behind it, and `eth1`
to `peer`, a bare machine the checks drive. The switch, camera and access
point each announce themselves with LLDP.

Write `minilldp.c` — five `TODO`s. Run it on `h1`'s switch-facing port:

```
netlab sh h1 ./labs/14-support/03-lldp/bin/minilldp eth0 h1-test 6
```

It announces `h1-test` for six seconds and then prints the neighbours it
heard. You should see the switch, with everything it announces — and *only*
the switch, because the camera and access point are behind it and their
link-local LLDP does not cross the bridge. Watch your own frames go out
(`netlab sh h1 tcpdump -i eth0 -e -v ether proto 0x88cc`) and note the
destination address, the TLV order, and the shutdown frame at the end. Then
try the switch trick from the questions: tell `sw1`'s bridge to forward the
group and run `minilldp` again to see the camera and access point appear.

`netlab check 14.3` checks what you announce, that you list the switch
correctly, and that a stream of malformed frames from `peer` neither fools
nor crashes your agent.

## Review questions

<details><summary>Why does running minilldp on h1 show only the switch, and not the camera and access point that are also on it?</summary>

The camera and access point are plugged into the switch, not into `h1`.
Their LLDP frames go to 01:80:c2:00:00:0e, a "nearest bridge" group
address, and a bridge does not forward it: the frames die at the switch.
`h1` is one hop from the switch and more than one hop from the others, and
LLDP is strictly one hop by design — that is what makes "my neighbour is X
on its port Y" meaningful. If you set `sw1`'s `group_fwd_mask` bit for this
address, the bridge forwards it and the hidden devices appear, which is
both the lab exercise and a real misconfiguration to look for.
</details>

<details><summary>Your parser reads the TLV length as the low 9 bits of the header but then reads that many bytes without checking. What breaks, and with what kind of frame?</summary>

A TLV can claim a length longer than the bytes actually left in the frame.
Reading `length` bytes from the TLV's value then reads past the end of your
receive buffer — an out-of-bounds read, the LLDP equivalent of the DNS
compression bug. A hostile neighbour sends exactly this (the lab's "says
200 bytes with 5 left" frame). The fix is the check your `parse_lldpdu`
makes before touching a value: the 2-byte header and the `length`-byte
value must both fit in what remains, or the whole LLDPDU is discarded.
</details>

<details><summary>The capabilities TLV carries two 16-bit masks. Why two, and which one should you report?</summary>

The first mask is what the system *is capable of* — a device may be able to
act as a bridge and a router — and the second is what is *currently
enabled*. A box that can route but has routing turned off advertises the
router bit in the first mask and not the second. What is actually running
is the enabled mask, so that is what you report (and what the lab checks).
Reading the capability mask alone, without the enabled mask, would
overstate what the neighbour is doing.
</details>

## Going deeper

- IEEE 802.1AB (LLDP itself) and 802.1Q Annex D for the 802.1 TLVs; the
  "nearest bridge" group addresses are in 802.1Q Table 8-1
- `lldpd` and `lldpctl` (open source) and Cisco's CDP (the proprietary
  predecessor, EtherType 0x2000) as the real implementations; `tcpdump -v`
  decodes LLDP fully
- LLDP-MED, the extensions phones and switches use to negotiate the voice
  VLAN and PoE power — a frequent target because it is trusted to place a
  device in a VLAN
- The `PACKET_ADD_MEMBERSHIP`/`PACKET_MR_MULTICAST` path in the kernel
  (`net/packet/af_packet.c`, `packet_mc_add`) and how it maps to the
  device's `dev_mc_add`
- Linux's own bridge `group_fwd_mask` (`net/bridge/br_input.c`): which of
  the reserved group addresses it will forward, and why most are pinned
  off
