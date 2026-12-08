# 10.1 TUN: a network interface backed by a program

## Why this matters

Every interface so far had a driver in the kernel on its far side: a
veth peer, a bridge, real hardware. A **TUN** device has a file
descriptor there instead. What the kernel transmits on the interface, a
program reads; what the program writes, the kernel receives on the
interface as if it had come from a wire.

That one trick is how user-space VPNs work (OpenVPN, the user-space
WireGuard implementations, Tailscale, OpenConnect, `ssh -w`): the
routing table sends packets into the TUN device, the program reads them,
encrypts them and sends them to its peer over an ordinary socket, and
writes what comes back. It is also how user-space network stacks,
protocol fuzzers and emulators attach themselves to a real kernel. For
your own work it is the cheapest way to stand in for a whole network:
any address behind the interface is yours to answer for, in a hundred
lines of C, with the real kernel as the peer.

## Concepts

**Two ends.** A TUN device has a network side (an interface with a name,
flags, an MTU, routes pointing to it) and a file side (a descriptor in
one process).

```
     kernel IP stack                               your program
  route: 10.10.9.0/24 dev tun0
          |                                     read(fd)  -> one IP packet the
          v                                                  kernel "transmitted"
   +-------------+        /dev/net/tun
   |    tun0     | <====================> fd
   +-------------+
          ^                                     write(fd) -> one IP packet the
          |                                                  kernel "receives"
   ip_rcv(), routing, forwarding ...
```

**The directions are from the kernel's point of view**, and that takes a
moment to get used to. A packet the kernel *transmits* on tun0 comes out
of your `read()`. A packet you `write()` is *received* on tun0 and goes
through everything a received packet goes through: prerouting, the
routing decision, delivery to a local socket or forwarding. `tcpdump -i
tun0` shows both, and the interface's TX counter counts what you read.

**Layer 3, no link layer.** A TUN device carries bare IP packets. There
is no Ethernet header, no MAC address, no ARP: the interface has the
flags `POINTOPOINT` and `NOARP`, and link type "none". A route to a TUN
device needs no gateway; whatever is routed there simply appears on the
descriptor. (Its sibling TAP carries Ethernet frames: lab 10.2.)

**One read, one packet.** The descriptor is not a byte stream. Each
`read()` returns exactly one packet, each `write()` must be exactly one
packet, and a buffer too small for the packet truncates it. Use a buffer
at least as large as the MTU.

**An optional 4-byte prefix.** By default every packet is preceded by a
small header, two bytes of flags and the two-byte EtherType
(0x0800 IPv4, 0x86DD IPv6), in both directions. The flag `IFF_NO_PI`
turns it off; the program then tells IPv4 from IPv6 by the version
nibble of the first byte. You will meet both conventions in other
people's code, and a program that gets it wrong sees every packet
shifted by four bytes.

**Lifetime.** The interface exists while the descriptor is open. Close
it (or let the process die) and the interface, its addresses and the
routes through it are gone. A *persistent* device, made with
`ip tuntap add` or the `TUNSETPERSIST` ioctl, outlives the program; it
shows `NO-CARRIER` while no program is attached and a program attaches
by asking for the existing name.

**The program is the network.** Nothing behind a TUN device has an
address unless the program acts as if it had. If a prefix is routed to
tun0, every packet to any address in it arrives at the program, which
may answer as that address, forward it somewhere, or stay silent.
Addresses assigned to tun0 itself are different: those are the kernel's
own, and the kernel answers for them without the program ever seeing a
packet.

## In the kernel and in C

- Creating the interface:

  ```c
  int fd = open("/dev/net/tun", O_RDWR);
  struct ifreq ifr = { 0 };
  strncpy(ifr.ifr_name, "tun0", IFNAMSIZ - 1);   /* "" or "tun%d": the kernel picks */
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  ioctl(fd, TUNSETIFF, &ifr);                    /* ifr.ifr_name now holds the real name */
  ```

  `/dev/net/tun` is a character device (major 10, minor 200). Opening it
  gives a descriptor that is not attached to anything; `TUNSETIFF`
  creates the interface, or attaches to an existing persistent one.
  Creating needs `CAP_NET_ADMIN`.
- Constants from `<linux/if_tun.h>`: `IFF_TUN` 0x0001, `IFF_TAP` 0x0002,
  `IFF_NO_PI` 0x1000, `IFF_MULTI_QUEUE` 0x0100, `IFF_VNET_HDR` 0x4000.
  `TUNSETIFF` is `_IOW('T', 202, int)`, which is 0x400454ca on x86 and
  ARM; `TUNSETPERSIST` is 0x400454cb, `TUNSETOWNER` 0x400454cc. The
  prefix is `struct tun_pi { __u16 flags; __be16 proto; }`.
- In a disassembler, a program that opens the string `/dev/net/tun` and
  calls `ioctl` with 0x400454ca is creating a tunnel interface, and the
  16-bit value it stores at offset 16 of the `ifreq` (`ifr_flags`) tells
  you which kind: 0x1001 is TUN without the prefix, 0x1002 TAP without,
  0x0001 TUN with. From there, follow the descriptor: the function that
  `read()`s from it is the entry point of the program's outbound packet
  processing (encrypt and send), and the place that `write()`s to it is
  where received, decrypted packets enter the system. In VPN clients on
  embedded devices this is the fastest way to find the crypto.
- The driver is `drivers/net/tun.c`. `tun_chr_open()` allocates a
  `struct tun_file`; `tun_set_iff()` allocates the `net_device`
  (`tun_net_init()` sets type `ARPHRD_NONE`, flags
  `IFF_POINTOPOINT | IFF_NOARP | IFF_MULTICAST`, MTU 1500 for TUN) and
  registers it. The transmit function `tun_net_xmit()` does not send
  anything: it puts the skb on a ring belonging to the file and wakes
  the reader. `tun_chr_read_iter()` → `tun_do_read()` copies one skb to
  user space. In the other direction `tun_chr_write_iter()` →
  `tun_get_user()` builds an skb from the user's bytes, sets its
  protocol from the prefix or from the IP version nibble, and hands it
  to the receive path.
- If the program does not read fast enough, the ring fills (its size is
  the interface's `txqueuelen`, 500 by default) and further packets are
  dropped and counted as TX drops on the interface. `poll()` and
  `O_NONBLOCK` work on the descriptor as on a socket.
- A reply the program writes is an ordinary received packet: the source
  address must be one the kernel will accept on that interface (with
  strict `rp_filter`, one that routes back to tun0), checksums must be
  right, and if it is to be forwarded, forwarding must be on. Nothing in
  the TUN driver validates the packet; the IP stack does, exactly as for
  a packet from a wire.
- `IFF_MULTI_QUEUE` lets several descriptors attach to one interface,
  with flows hashed over them; `IFF_VNET_HDR` adds a
  `struct virtio_net_hdr` in front of each packet so that checksum and
  segmentation offload can cross the descriptor. Hypervisors use both.

## Lab

```
 h1 10.10.1.2 ---- 10.10.1.1 r1 ==== tun0 ==== tunecho
                                     10.10.X.0/24 (see `netlab status`)
```

h1's default route points to r1. r1 is a router. You write `tunecho`,
which creates tun0 on r1 and answers ping for every address routed into
it. `netlab status` shows this run's prefix and the three commands.

1. Before writing code, see a TUN device without a program:
   `ip tuntap add dev t0 mode tun` on r1, `ip -d link show t0`, bring it
   up. Note the link type, the flags, and the carrier state. Delete it
   (`ip tuntap del dev t0 mode tun`).
2. **Implement `tun_open()`.** Build with `make`, run
   `netlab sh r1 ./bin/tunecho tun0`, and in a second shell look at tun0
   on r1. Stop the program: is tun0 still there?
3. With the program running, bring tun0 up and add the route from
   `netlab status`. Add a temporary `printf` of the length and first
   byte of everything `read()` returns, and ping an address in the
   prefix from h1. What arrives? Does anything arrive that h1 did not
   send? (Look at the first nibble of each packet.)
4. Run `tcpdump -lni tun0` on r1 during the ping. In which direction does
   tcpdump show the request? What is its TTL, and why?
5. **Implement `handle()`.** Ping two different addresses in the prefix
   from h1. Check the replies in a capture on h1: source address, TTL,
   checksums (`tcpdump -vv` flags a bad one).
6. Break it on purpose, one at a time, and observe where the reply dies:
   leave the IP header checksum stale (`nstat -az IpInHdrErrors` on r1);
   forget to swap the addresses; reply with a source address outside
   the prefix.
7. Give tun0 the address `PREFIX.1/24` and ping it from h1 while
   watching your program's output. Who answered?
8. Remove `IFF_NO_PI` from the flags and print the first eight bytes of
   each packet. Put it back.

Then run `netlab check`. The check starts your program itself, brings
tun0 up and adds the route.

## Review questions

<details><summary>A VPN client reads a packet from its TUN descriptor. Where did that packet come from, and what decided that it should go there?</summary>

From the local IP stack: an application's socket (or a forwarded
packet) produced an IP packet, the routing table chose a route whose
device is the TUN interface, and the kernel "transmitted" it there. The
driver's transmit function queued it for the descriptor. So what goes
through the VPN is decided entirely by routes: a default route via the
TUN device sends everything, a route for one prefix sends only that
("split tunnel"). The client then encapsulates the packet and sends it
from an ordinary UDP or TCP socket, whose packets must *not* be routed
into the tunnel again; that is why VPN clients add a host route for the
server's address or use policy routing.
</details>

<details><summary>Your program writes a well-formed echo reply to the descriptor and the pinging host never gets it. Name three things the kernel may have objected to.</summary>

The written packet is received on the interface like any other. The IP
header checksum may be wrong (dropped in `ip_rcv()`, counted in
`IpInHdrErrors`). The destination may not be routable, or forwarding may
be off, if the reply is for another host. Reverse-path filtering may
reject a source address that does not route back to the TUN device. A
firewall rule may drop it in prerouting or forward. And if the ICMP
checksum is wrong, the packet is forwarded fine and discarded by the
pinging host's ICMP input instead.
</details>

<details><summary>What is the difference between assigning 10.10.9.1/24 to tun0 and routing 10.10.9.0/24 to tun0, as far as the program is concerned?</summary>

Assigning the address makes 10.10.9.1 a local address of the kernel (a
route in table `local`) and, as a side effect, adds the connected route
for the /24 to tun0. Packets to 10.10.9.1 are delivered locally: the
kernel answers ping itself and the program never sees them. Packets to
every other address in the /24 follow the connected route into the
device and arrive at the program. A plain route without an address gives
the program all of the prefix.
</details>

<details><summary>A program reads from a TUN device with a 1024-byte buffer. What happens to a 1400-byte packet, and to the bytes that did not fit?</summary>

`read()` returns 1024 bytes and the rest of the packet is discarded; the
next `read()` returns the next packet, not the remainder. The descriptor
has datagram semantics, like a UDP socket. (With the packet-information
prefix enabled, its flags field has `TUN_PKT_STRIP` set to say so.) The
buffer must be at least the interface MTU, plus 4 if the prefix is on.
</details>

<details><summary>Why does a TUN interface need no ARP, and what does that imply for a route through it?</summary>

ARP exists to find the link-layer address of the next hop on a medium
where frames need one. A TUN device has no link layer: a packet handed
to it is simply delivered to the one reader. So the interface is
`NOARP`, has no hardware address, and a route needs only the device
(`ip route add PREFIX dev tun0`): there is no next hop to resolve.
</details>

## Going deeper

- `Documentation/networking/tuntap.rst`
- `drivers/net/tun.c`; `include/uapi/linux/if_tun.h` for every ioctl
- `man 8 ip-tuntap`: persistent devices, `user` and `group` ownership so
  that an unprivileged program can attach
- The source of a small VPN: `simpletun`, or the TUN handling in
  wireguard-go (`tun/tun_linux.go`), which also shows `IFF_VNET_HDR` and
  offloads
- `ssh -w` and `PermitTunnel`: a TUN device at each end of an SSH
  connection
- Module 9 (tunnels): the in-kernel equivalents, where the "program" is
  a kernel module and no copy to user space happens
