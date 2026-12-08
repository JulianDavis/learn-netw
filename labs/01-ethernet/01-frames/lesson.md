# 1.1 Ethernet frames and MAC addresses

## Why this matters

Everything else in this course rides inside Ethernet frames, or inside
something built to look like them (WiFi data frames, TAP devices, VXLAN, most
VPNs). On embedded targets you will often be below the IP stack: a bootloader
speaking raw frames, a vendor discovery protocol with its own EtherType, a
factory-test daemon on a packet socket. Being able to read and craft a frame
with nothing but a socket is the base skill for all of it.

## Concepts

**What is on the wire, and what you get to see**

| Bytes | Field | In a capture? |
|---|---|---|
| 7 | preamble (`55 55 ...`) | no, consumed by the PHY |
| 1 | start frame delimiter (`d5`) | no |
| 6 | destination MAC | yes |
| 6 | source MAC | yes |
| 2 | EtherType (or length) | yes |
| 46-1500 | payload | yes |
| 4 | frame check sequence, a CRC-32 | no, checked and stripped by the NIC |

So a captured frame is 14 bytes of header plus payload: at most **1514** bytes
for the standard **MTU** of 1500. The MTU is the largest *payload* (the largest
IP packet), not the largest frame. On the wire the frame is 1518 with the FCS.
"Jumbo frames" raise the MTU, commonly to 9000; that was never standardised by
IEEE 802.3, and every device in the L2 segment has to agree on it.

**Minimum size.** A frame must be at least 64 bytes with FCS, so 60 as
captured. Shorter payloads are zero-padded, normally by the driver or the NIC.
A 28-byte ARP packet makes a 42-byte frame, and that is what tcpdump showed in
lab 0.2: veth is not a real NIC and never pads. On real hardware a *received*
ARP frame shows as 60 bytes with a trailer, while one you *send* still shows
as 42, because the capture tap sits above the code that pads.

**MAC addresses** are 48 bits. Two bits of the first byte carry meaning:

| Bit of first byte | Name | 0 | 1 |
|---|---|---|---|
| `0x01` | I/G | individual (unicast) | group (multicast or broadcast) |
| `0x02` | U/L | universally administered (vendor-assigned) | locally administered |

Ethernet sends each byte least-significant bit first, so I/G is the very first
address bit on the wire. In a universally administered address the first three
bytes are the vendor's **OUI**. netlab's addresses start with `02`: unicast,
locally administered, guaranteed not to collide with any vendor. The kernel's
`eth_random_addr()` does the same thing (clear `0x01`, set `0x02`), which is
why random MACs always have a second hex digit of 2, 6, a or e.

Group addresses you will meet:

| Address | Meaning |
|---|---|
| `ff:ff:ff:ff:ff:ff` | broadcast: every station on the segment |
| `01:00:5e:00:00:00` - `01:00:5e:7f:ff:ff` | IPv4 multicast (low 23 bits of the group IP) |
| `33:33:xx:xx:xx:xx` | IPv6 multicast (low 32 bits of the group address) |
| `01:80:c2:00:00:00` - `...:0f` | link-local control protocols (STP, LLDP, pause frames); bridges never forward these |

**EtherType or length.** The two bytes after the source MAC are an EtherType
if they are `0x0600` (1536) or greater. Values up to 1500 are instead a
*length*, and the payload starts with an 802.2 LLC header. Almost everything
uses EtherType ("Ethernet II") framing; spanning tree BPDUs are the length
format you are most likely to meet. `0x88b5` and `0x88b6` are reserved for
local experiments, so this lab uses `0x88b5`.

## In the kernel and in C

Constants from `<linux/if_ether.h>`: `ETH_ALEN` 6, `ETH_HLEN` 14, `ETH_ZLEN` 60,
`ETH_DATA_LEN` 1500, `ETH_FRAME_LEN` 1514, `ETH_P_802_3_MIN` 0x0600, and the
header itself:

```c
struct ethhdr {
    unsigned char h_dest[ETH_ALEN];
    unsigned char h_source[ETH_ALEN];
    __be16        h_proto;          /* network byte order */
} __attribute__((packed));
```

Raw frames go through a **packet socket** (`man 7 packet`), which needs
`CAP_NET_RAW`:

```c
int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
```

- `SOCK_RAW`: you send and receive the whole frame, link header included.
  `SOCK_DGRAM`: the kernel builds and strips the link header for you from the
  address you pass.
- The third argument is in **network byte order**. Forgetting `htons()` is the
  classic bug: on little-endian `ETH_P_ALL` (3) becomes protocol `0x0300`, the
  call succeeds, and the socket never receives anything. Protocol `0` is
  legal and means "receive nothing", which is ideal for a send-only socket.
- In a disassembler on x86 or little-endian ARM, `socket(0x11, 3, 0x300)` is
  exactly this call: `AF_PACKET` is 17, `SOCK_RAW` is 3. Old firmware may use
  the obsolete `socket(AF_INET, SOCK_PACKET, ...)`, where `SOCK_PACKET` is 10.

The address type is `struct sockaddr_ll`, 20 bytes:

```c
struct sockaddr_ll {
    unsigned short sll_family;   /* +0  AF_PACKET */
    __be16         sll_protocol; /* +2  EtherType, network order */
    int            sll_ifindex;  /* +4  which interface */
    unsigned short sll_hatype;   /* +8  ARPHRD_ETHER on receive */
    unsigned char  sll_pkttype;  /* +10 set on receive, lab 1.2 */
    unsigned char  sll_halen;    /* +11 6 for Ethernet */
    unsigned char  sll_addr[8];  /* +12 */
};
```

For sending with `SOCK_RAW`, the field that matters is `sll_ifindex`: the
destination is whatever you wrote into the frame, the kernel does not look at
`sll_addr`. The kernel also does not fill in the source MAC for you. You can
write any source address you like, which is all "MAC spoofing" is.

Interfaces are identified by index, not name. `if_nametoindex("eth0")` wraps
`ioctl(fd, SIOCGIFINDEX, &ifr)` (`0x8933`). The interface's own MAC comes from
`ioctl(fd, SIOCGIFHWADDR, &ifr)` (`0x8927`), returned in
`ifr.ifr_hwaddr.sa_data`. `struct ifreq` is a 16-byte name followed by a
union; these `0x89xx` ioctl numbers on any socket fd are a reliable marker of
interface-configuration code in a binary.

## Lab

```
   h1 eth0 10.1.1.1/24 ================ eth0 10.1.1.2/24 h2
      02:00:00:00:01:00                    02:00:00:00:02:00
```

1. `netlab sh h1 ip link show eth0`. Decode the first byte of the MAC and of
   the `brd` address using the table above.
2. On h2 run `tcpdump -l -i eth0 -n -e -xx`, ping it once from h1, and find a
   frame shorter than 60 bytes. Explain to yourself why that is possible here.
3. Implement `sendframe.c` in this directory (the TODOs mark what is left).
   Build with `make`; the binary lands in `bin/`.
4. Watch on h2 with `tcpdump -l -i eth0 -n -e -xx ether proto 0x88b5`, then from
   the repo root:

   ```
   netlab sh h1 labs/01-ethernet/01-frames/bin/sendframe eth0 02:00:00:00:02:00 88b5 "hello"
   ```
5. Send to `ff:ff:ff:ff:ff:ff`, then to a MAC that belongs to nobody. Does h2's
   tcpdump still show the last one? Keep the answer in mind for lab 1.3.
6. Send with "EtherType" `0100`. How does tcpdump interpret the frame now?

Then run `netlab check`.

## Review questions

<details><summary>You capture on a real NIC and see your own outgoing ARP request as 42 bytes. Was a 42-byte frame transmitted?</summary>

No. The tap is above the driver. The driver or the hardware pads to 60 bytes
(64 with FCS) after the capture point. The receiver's capture shows 60.
</details>

<details><summary>What does a first byte of 0x33 tell you about a MAC address?</summary>

`0x33` is `0011 0011`. Bit `0x01` is set, so it is a group address; bit `0x02`
is set, so it is locally administered. `33:33:...` is the IPv6 multicast
range.
</details>

<details><summary>A device sends frames whose type/length field is 0x0026. What follows the 14-byte header?</summary>

`0x0026` is below `0x0600`, so it is a length (38 bytes), and the payload
starts with an 802.2 LLC header. A destination of `01:80:c2:00:00:00` with
LLC bytes `42 42 03` would be a spanning tree BPDU.
</details>

<details><summary>socket(AF_PACKET, SOCK_RAW, ETH_P_IP) on a little-endian machine receives nothing. Why, and why does it not fail?</summary>

The protocol must be `htons(ETH_P_IP)`. Without it the socket is registered
for protocol `0x0008`, which is a valid number that simply never matches a
received frame. The kernel has no way to know you meant something else.
</details>

<details><summary>With MTU 1500, how big is the largest frame in a capture, and on the wire?</summary>

1514 in a capture (14 header + 1500 payload). 1518 on the wire with the FCS,
or 1522 if it carries one VLAN tag (lab 1.4).
</details>

## Going deeper

- `man 7 packet`, `man 7 netdevice` (the `SIOCGIF*` ioctls)
- `include/uapi/linux/if_ether.h`, `include/uapi/linux/if_packet.h`
- `net/ethernet/eth.c`: `eth_type_trans()`, `eth_header()`
- `net/packet/af_packet.c`: `packet_create()`, `packet_snd()`
- IEEE 802.3 clause 3 (frame format); the IEEE OUI registry for vendor lookups
