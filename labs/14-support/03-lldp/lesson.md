# 14.3 LLDP: what the neighbour on the cable says about itself

## Why this matters

Connect two devices with a cable and, if they speak LLDP, each learns
within half a minute what is at the other end: its name, its model and
software version, the name of the port the cable is in, the address of
its management interface, the VLAN of the port. Nothing is configured
for this and nobody logs in. Each device sends one frame every thirty
seconds to a multicast address that does not travel beyond the link.

Network management systems draw their topology maps from it. So can
anyone else with a port: one frame per neighbour, unauthenticated,
containing what you would otherwise have to fingerprint. And it works
in the other direction. An LLDP agent runs on switches, phones, access
points and cameras, usually as root, and parses a list of
type-length-value fields from whatever is plugged into the port.
LLDP agents, and those of its Cisco counterpart CDP, have had
remotely exploitable bugs in exactly this code.

In this lab you write such an agent: it announces a station, keeps a
table of what it hears, and is sent frames that a careless parser
gets wrong.

## Concepts

**The frame** is plain Ethernet II with EtherType **0x88cc**. The
destination is the group address **01:80:c2:00:00:0e**, "nearest
bridge". The block 01:80:c2:00:00:00 to :0f is reserved for protocols
that talk to the neighbouring bridge (:00 is spanning tree, lab 2.4),
and a bridge does not forward frames sent to them. An LLDP frame
therefore crosses exactly one link, and that is what gives its content
a meaning: "my neighbour on this port is X, on its port Y". There is
no IP header and none of the stations needs an address.

**The LLDPDU**, the payload, is a list of TLVs. Each begins with two
bytes:

```
  0                   1
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
 +-------------+-----------------+----------------
 |   type (7)  |    length (9)   |  value, 0 to 511 bytes
 +-------------+-----------------+----------------
```

so the first byte holds the type and the top bit of the length:
`02 07` is type 1, length 7.

| Type | Name | Value |
|---|---|---|
| 1 | chassis ID | a subtype byte, then the ID |
| 2 | port ID | a subtype byte, then the ID |
| 3 | time to live | 16 bits, seconds |
| 4 | port description | text |
| 5 | system name | text |
| 6 | system description | text |
| 7 | system capabilities | two 16-bit masks: what it can do, what is enabled |
| 8 | management address | see below |
| 127 | organizationally specific | a 3-byte OUI, a subtype byte, then whatever that organization defined |
| 0 | end of LLDPDU | nothing; length 0 |

Rules that a receiver enforces:

- The first three TLVs are chassis ID, port ID and TTL, in that order,
  and each occurs exactly once. An LLDPDU that breaks this is
  discarded whole.
- TLVs of a type the receiver does not know are skipped. That is the
  point of a TLV format: the length says how far to skip without
  understanding the content.
- The End TLV marks the end because Ethernet does not: a frame shorter
  than 60 bytes is padded with zeros by the sender's hardware, and the
  receiver gets the padding as data. Two zero bytes happen to read as
  an End TLV. In this lab an LLDPDU that simply stops after a complete
  TLV, without an End TLV, is accepted as well.

Text values are not zero-terminated and not guaranteed to be text.

**Chassis ID and port ID** each begin with a subtype that says what
kind of identifier follows. The two TLVs number their subtypes
differently:

| | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|
| chassis ID | | MAC address | network address | interface name | locally assigned |
| port ID | MAC address | network address | interface name | | locally assigned |

A network address starts with one more byte, the address family (1 for
IPv4). The pair (chassis ID, port ID), compared byte for byte including
the subtypes, identifies one neighbour. A switch sends a different
port ID on each port, and a station that hears the same pair again
replaces what it knew.

**Capabilities** are bits: 0 other, 1 repeater, 2 bridge, 3 WLAN access
point, 4 router, 5 telephone, 6 DOCSIS device, 7 station only. The
first mask is what the system could do and the second what it is doing
now; report the second.

**The management address TLV** has the most structure, and it is where
parsers have most often gone wrong:

```
 1 byte    length of the next two fields together (2 to 32)
 1 byte    address family: 1 IPv4 (4 address bytes), 2 IPv6 (16)
 n bytes   the address
 1 byte    interface numbering subtype
 4 bytes   interface number
 1 byte    length of an object identifier, then the OID
```

A length byte inside a TLV, taken from the wire, that says how many
bytes to copy into a field the receiver has declared with a fixed
size: an IPv4 management address is `05 01` and four bytes, and
nothing but the parser stops a neighbour from sending `ff 01` and 254
bytes.

**Organizationally specific TLVs** carry everything else. The OUI
00-80-c2 is IEEE 802.1 (subtype 1: the port's VLAN ID, 16 bits),
00-12-0f is IEEE 802.3 (link speed and duplex, power over Ethernet,
maximum frame size), 00-12-bb is LLDP-MED, used between switches and
phones for the voice VLAN and power. Vendors use their own OUIs.

**Time to live.** A neighbour is kept until its TTL has passed without
a new LLDPDU from it. The usual values are an interval of 30 s and a
TTL of four intervals, 120 s. A station that goes away on purpose
sends a *shutdown LLDPDU*: chassis ID, port ID, a TTL of 0 and the End
TLV, nothing else. The receiver deletes the entry at once.

**What it gives away, and what it is worth.** The system description
is normally the operating system and its exact version. The management
address says where the control plane is. Port and VLAN IDs describe
the network's layout. All of it is sent to whoever is connected. And
all of it is a claim: a station can announce any name, any
capabilities and any chassis ID, and as many different ones as it
likes, which is why a neighbour table has a fixed size. Where LLDP-MED
assigns a voice VLAN to "a phone", a host that announces itself as a
phone gets into that VLAN.

## In the kernel and in C

- **The socket** is `socket(AF_PACKET, SOCK_RAW, htons(0x88cc))`,
  bound with a `struct sockaddr_ll` that has `sll_protocol` and
  `sll_ifindex` set (lab 1.2). With `SOCK_RAW` every frame read or
  written begins with the Ethernet header, and the kernel fills in
  nothing: the program writes the destination, its own MAC address
  (`SIOCGIFHWADDR`) and the EtherType.
- **A socket for one EtherType does not see transmitted frames.**
  Outgoing frames are shown only to sockets opened for `ETH_P_ALL`
  (where they have `sll_pkttype == PACKET_OUTGOING`), and never to the
  socket that sent them. Two LLDP agents on one interface do not hear
  each other, and `tcpdump` sees both.
- **The multicast filter.** A network card passes up frames for its
  own address, for broadcast, and for the group addresses in its
  filter. Nothing has put 01:80:c2:00:00:0e there, so the program
  does:

  ```c
  struct packet_mreq mreq = {
      .mr_ifindex = ifindex,
      .mr_type    = PACKET_MR_MULTICAST,
      .mr_alen    = 6,
      .mr_address = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e },
  };
  setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
  ```

  In the kernel this is `packet_mc_add()`, which calls `dev_mc_add()`
  for the device. The address appears in `ip maddr show dev eth0` for
  as long as the socket is open; the kernel removes it when the socket
  is closed. A veth device has no filter and delivers every frame, so
  in this lab the program would receive without the membership. On
  hardware it would not, and the check asks for it. It is the same
  call as the promiscuous mode of lab 1.3, which is
  `PACKET_MR_PROMISC`.
- **`recvfrom()`** returns one frame per call and its length. The
  LLDPDU is what follows the 14-byte header, and its length is the
  frame's length minus 14: that number, not any field in the frame, is
  the bound for the parser.
- **Parsing.** Before a TLV's value is touched, two things must fit
  into what is left: the two header bytes, then `length` bytes. After
  that every type has its own minimum (a chassis ID needs a subtype
  and at least one byte, a TTL two bytes) and every copy its own
  maximum, the size of the destination. A value copied into a `char`
  array needs room for a terminating zero that the wire does not
  supply, and should have its unprintable bytes replaced before it is
  written to a terminal or a log.
- **The table** is an array of fixed size, searched by comparing
  lengths and bytes of both IDs. Expiry uses `CLOCK_MONOTONIC`: the
  wall clock can jump, and an entry must not live for an hour because
  the time was corrected.
- **Timing.** One `poll()` waits for a frame or for the next
  transmission, whichever is first, with the time remaining as its
  timeout. This is the usual loop of a protocol daemon without
  threads.
- **A Linux bridge and LLDP.** `br_handle_frame()` treats the reserved
  block separately. A frame to 01:80:c2:00:00:0e that arrives on a
  bridge port is not forwarded; it is handed to the stack as received
  on *that port*, so that an LLDP agent with a socket on the port
  device gets it. This is why `lldpd` on a Linux switch listens on
  each port and not on `br0`. The bridge option `group_fwd_mask` has
  one bit per address of the block, bit n for 01:80:c2:00:00:0n. With
  bit 14 set (0x4000) the bridge forwards LLDP like any other
  multicast. Bits 0, 1 and 2 (spanning tree, pause frames, link
  aggregation) cannot be set.
- **In a disassembler** an LLDP agent is `socket(17, 3, 0xcc88)` (the
  EtherType as `htons()` leaves it on a little-endian machine), a
  `setsockopt(fd, 0x107, 1, ...)` with a 16-byte structure, and the
  bytes `01 80 c2 00 00 0e` in the data section. The TLV walk is a loop
  that loads two bytes and computes `b0 >> 1` and `(b0 & 1) << 8 | b1`,
  or loads 16 bits, swaps them, and uses `>> 9` and `& 0x1ff`. Below it
  is a `switch` on the type. What to check: the comparison of the
  cursor plus the length with the end of the frame; in each case of
  the switch, whether the length is compared with a constant before a
  `memcpy()` into a fixed-size field; and for type 8, what is done
  with the first byte of the value.

## Lab

```
  cam eth0 --- p2 +-----+
                  | sw1 | p1 --- eth0  h1  eth1 --- eth0 peer
  ap  eth0 --- p3 +-----+
                  br0 (a Linux bridge)
```

No addresses anywhere. sw1, cam and ap each announce themselves once a
second. peer says nothing by itself: the check uses it to send h1
frames of its own.

Your program is `minilldp IFACE NAME [SECONDS]`. It announces a
station named NAME on IFACE once a second, with a TTL of 4, listens,
sends a shutdown LLDPDU after SECONDS and prints the table. `main()`,
the printing and the structures are given; the comment at the top of
the file shows the output. You write five functions.

1. **Read a frame first.** `netlab sh h1 tcpdump -leni eth0 -XX ether
   proto 0x88cc` shows one frame a second from the switch. Take one
   and decode it by hand: split each two-byte header into type and
   length, and name each TLV. Where does the frame end, and what are
   its last two bytes? Then let `tcpdump -v` do the same and compare.
2. **`open_socket()`.** Run `./bin/minilldp eth0 test 30` in h1 and,
   beside it, `netlab sh h1 ip maddr show dev eth0`. Stop the program
   and look again.
3. **`build_frame()`.** Capture on sw1's p1 (`netlab sh sw1 tcpdump
   -leni p1 -v ether proto 0x88cc`) and check your frames against the
   switch's: destination, source, the order of the TLVs, the TTL. The
   last frame the program sends must be the shutdown LLDPDU.
4. **`parse_lldpdu()`, `update_table()`, `expire_table()`.** Run
   `./bin/minilldp eth0 test 3`. Compare the output with what tcpdump
   decoded in step 1.
5. **How many neighbours?** cam and ap announce themselves too, and
   they are on the same switch. Why does your table have one entry?
   Capture on sw1's p2 to see that the camera's frames do arrive at
   the switch.
6. **Make the bridge forward them.**

   ```
   netlab sh sw1 ip link set br0 type bridge group_fwd_mask 0x4000
   ```

   Run minilldp again and write down the camera's system name and the
   access point's software version: the check asks for them. Then try
   a mask of 0x1. What does the kernel say, and what would it mean for
   a network if that bit could be set? Set the mask back to 0 before
   you run `netlab check`, which expects the bridge as it was built.
7. **Send it bad frames.** From peer, with h1 listening on eth1
   (`./bin/minilldp eth1 test 5`):

   ```
   netlab sh peer python3 lib/netlab/inject.py eth0 \
     "0180c200000e 02aa00000001 88cc 0206 07 6f6e6c696e 0403 05 6531 0602 0078 0a03 6f6e65 0000"
   ```

   That is a well-formed LLDPDU from a station "onlin", port "e1",
   with a system name. Decode it, then break it in one way at a time
   and predict what your program does: change the last TLV header to
   `0ac8` (it now claims 200 bytes); move the port ID in front of the
   chassis ID; drop the TTL; cut the frame after `0a`; change the TTL
   to `0000` after having sent the good frame. The program must print
   a correct table each time and never crash. Running it under
   `valgrind`, or built with `-fsanitize=address`, tells you about
   reads that happen to do no harm.

Then run `netlab check`.

## Review questions

<details><summary>h1 hears the switch but not the camera, which is on the same bridge. What decides that, and what does group_fwd_mask 0x4000 change?</summary>

The destination address. 01:80:c2:00:00:0e is in the block that a
bridge does not forward. The camera's frame arrives on p2, and the
bridge code hands it to the local stack as received on p2 and stops
there; it is never flooded to p1. The switch's own announcement on p1
reaches h1 because it is sent on that link. With bit 14 of
`group_fwd_mask` set, the bridge treats this one address as ordinary
multicast and floods it, and h1 hears every station on the bridge.
h1's table is then wrong in the sense LLDP intends: the camera is
listed as a neighbour on eth0 although the neighbour there is the
switch. That is the usual sign of a misconfigured or non-conforming
bridge in a topology map, and unmanaged switches that flood the
reserved addresses do exist.
</details>

<details><summary>A TLV header says 200 bytes and 5 remain. What does a parser without the check do, and why does the damage depend on where the frame was stored?</summary>

It reads 200 bytes from the start of the value. If the receive buffer
is 2048 bytes on the stack, as here, the 195 bytes beyond the frame
are inside the buffer: left over from an earlier, longer frame, or
never written. Nothing faults, and the neighbour gets a system name
made of another station's data, which a tool then prints or sends to a
management system. If the frame was stored in a block allocated to
fit, the read runs into neighbouring heap memory, and the same bug is
an information leak or a crash. If the value is then copied somewhere
with the claimed length, it is an overflow. One missing comparison,
three different severities, and which one applies cannot be seen at
the parse site alone.
</details>

<details><summary>Why must a second chassis ID later in the LLDPDU make the receiver discard the frame, when it could just keep the first or the last?</summary>

Because two programs that disagree about which one counts can be
played against each other. The table is keyed by chassis ID and port
ID. If the parser keeps the last chassis ID while another component
(a switch's security feature, a monitoring system, an earlier
validation step in the same program) used the first, a station can
pass a check under one identity and be recorded under another, or
overwrite another neighbour's entry. Rejecting what the format does
not allow is cheaper than defining and testing a behaviour for it.
The same reasoning applies to the order of the first three TLVs.
</details>

<details><summary>A station announces capabilities 0x0014 0x0004. What is it, and what would you report?</summary>

The first mask has bits 2 and 4: it can act as a bridge and as a
router. The second has bit 2 only: bridging is enabled, routing is
not. Report "bridge". The capability mask describes the product, the
enabled mask the configuration, and it is the configuration that
tells you whether traffic can leave the VLAN through this device.
</details>

<details><summary>Your agent keeps 16 neighbours. A station on the link sends LLDPDUs with a new random chassis ID in each. What happens, and what are the alternatives?</summary>

The table fills, and from then on a new neighbour is ignored until an
entry expires; with a TTL of 65535 seconds in the forged frames that
is eighteen hours. Existing neighbours are still updated, because
they are found before a free slot is looked for. The alternatives are
all worse or more work: an unbounded table lets the station consume
memory until something fails; evicting the oldest entry lets it push
out the real neighbours; a limit on the TTL that is believed, or on
new entries per second, bounds the damage without removing it. On a
link with one legitimate neighbour, which is the normal case, a small
table is right.
</details>

## Going deeper

- IEEE 802.1AB-2016: clause 8 for the TLVs, clause 9 for the transmit
  and receive state machines and the validation rules; 802.1Q, the
  table of reserved addresses, for which bridge forwards which
  (LLDP may also be sent to 01:80:c2:00:00:03 and :00 to reach
  further)
- `man 7 packet`: `PACKET_ADD_MEMBERSHIP`, `struct packet_mreq`,
  `sll_pkttype`. `net/packet/af_packet.c`: `packet_mc_add()`.
  `net/bridge/br_input.c`: `br_handle_frame()`, the `switch` on the
  last byte of the destination
- `lldpd`: `src/daemon/protocols/lldp.c` is a complete decoder, with
  the macros it uses to check lengths; CVE-2015-8011 was a missing
  check on the management address there. `lldpcli show neighbors` is
  what your output imitates
- CDPwn (Armis, 2020): five vulnerabilities in Cisco's
  implementations of CDP, the proprietary predecessor of LLDP, most of
  them in the handling of a TLV whose length comes from the frame
- LLDP-MED (ANSI/TIA-1057) and voice VLAN assignment; what a host
  that claims to be a telephone is given
