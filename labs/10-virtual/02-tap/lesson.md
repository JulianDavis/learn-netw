# 10.2 TAP: a host that exists only in a program

## Why this matters

A TUN device (lab 10.1) gives a program IP packets. A **TAP** device
gives it Ethernet frames: the program is not a network behind a router
but a station on a LAN, with a MAC address, taking part in ARP, visible
to the switch.

This is what a virtual machine's network card is. QEMU, KVM-based
hypervisors, Firecracker and most emulators open a TAP device, plug its
interface end into a bridge on the host, and pass the frames to and from
the guest's emulated NIC. Layer-2 VPNs (OpenVPN in bridged mode, tinc)
do the same with a tunnel on the other side. And for your own work it is
how you attach an emulated firmware image to a lab network, or put a
hand-written protocol implementation on a real switch next to real
hosts.

In this lab the "virtual machine" is as small as it can be: a program
that answers ARP and ping. Writing it shows exactly what a host must do
before anyone can talk to it, which is less than one might think.

## Concepts

**Same device, other flag.** A TAP device is created like a TUN device,
with `IFF_TAP` instead of `IFF_TUN`. The interface side is then an
Ethernet interface: link type "ether", a (random) MAC address, broadcast
capable, ARP on. Each `read()` returns one Ethernet frame, starting with
the 6-byte destination address; each `write()` must be one whole frame.

```
   h1 ---- p1 +-----------+
              |    br0    | tap0 <==== fd ====> taphost
   h2 ---- p2 +-----------+                     (MAC and IP of its own)
```

**What a frame on the descriptor contains.** Destination MAC, source
MAC, EtherType, payload. No preamble and no frame check sequence: those
belong to the physical layer and never existed here. Nor is there
padding to the 60-byte Ethernet minimum; a 42-byte ARP frame is 42
bytes.

**The directions are again the kernel's.** What the kernel transmits on
tap0 arrives in `read()`; what the program writes is received on tap0.
With tap0 as a bridge port, "received on tap0" means: arrives at the
switch on that port. The bridge learns the frame's source MAC on port
tap0 and forwards the frame by its destination, as for any port.

**Two MAC addresses, two roles.** The interface tap0 has a MAC address
of its own. That is the address the *kernel* would use if the kernel
itself spoke on tap0 (if you gave tap0 an IP address, say). The host
behind the descriptor is a different station and uses whatever source
address the program writes into its frames. With tap0 enslaved to a
bridge, the kernel does not speak on it at all, and the interface's own
address plays no part. A hypervisor's guests have the MAC addresses
their configuration gives them, not those of their tap devices.

**What a host must do to be reachable.** For another station to ping
10.10.2.x on the same LAN:

1. It broadcasts an ARP request for the address. The host must answer
   with its MAC (lab 3.1): this is the only way anyone finds it.
2. It sends an echo request in a frame addressed to that MAC. The host
   must answer, in a frame addressed back to the sender's MAC.

That is all. No address was "assigned" anywhere; an address belongs to a
host because the host answers ARP for it. The same observation, made
with hostile intent, is ARP spoofing (module 3).

**What the program will also see.** A bridge floods broadcasts,
multicasts and frames for unknown destinations to all ports, so the
descriptor delivers other hosts' ARP requests, IPv6 neighbour discovery
and multicast, and the occasional unicast frame for someone else. A
station must check that a frame is for it (destination MAC is its own or
broadcast) and that the request is for its address, and ignore the
rest.

**TUN or TAP.** Use TUN when the program routes IP (a VPN between
networks, one address per client): less overhead, no ARP, no broadcast
traffic through the tunnel. Use TAP when the far side must be on the
same Ethernet segment: a VM's NIC, bridging two LANs, non-IP protocols,
anything that needs broadcast or DHCP from the local server.

## In the kernel and in C

- Creation is lab 10.1's `open("/dev/net/tun")` and `ioctl(TUNSETIFF)`
  with `ifr_flags = IFF_TAP | IFF_NO_PI` (0x1002). In `tun_set_iff()`
  the device is then set up by `ether_setup()`: type `ARPHRD_ETHER`, a
  random locally administered address (`eth_hw_addr_random()`), MTU
  1500. `TUNSETLINK` and the usual `SIOCSIFHWADDR` change link type and
  address.
- The frame on the descriptor:

  ```c
  struct ethhdr {                 /* <linux/if_ether.h>, 14 bytes */
      unsigned char h_dest[ETH_ALEN];
      unsigned char h_source[ETH_ALEN];
      __be16        h_proto;      /* ETH_P_IP 0x0800, ETH_P_ARP 0x0806, ETH_P_8021Q 0x8100 */
  };
  ```

  followed for ARP by the 28-byte `struct ether_arp`
  (`<netinet/if_ether.h>`): hardware type 1, protocol type 0x0800,
  lengths 6 and 4, operation (1 request, 2 reply), sender MAC and IP,
  target MAC and IP. A reply swaps sender and target and fills in the
  answer; the Ethernet header is addressed to the requester.
- On write, `tun_get_user()` calls `eth_type_trans()`, which reads the
  Ethernet header, sets `skb->protocol` and classifies the frame as for
  this host, broadcast, multicast or other host by comparing the
  destination with the *interface's* address. With the interface in a
  bridge the bridge's receive handler (`br_handle_frame()`) takes the
  frame before that classification matters.
- On the bridge, `br_fdb_update()` learns the source address of every
  frame the program writes, on port tap0: `bridge fdb show br br0`
  lists it as a dynamic entry that ages out after 300 seconds of
  silence, after which frames for the host are flooded until it speaks
  again.
- Hypervisors add `IFF_VNET_HDR`: every frame is then preceded by a
  `struct virtio_net_hdr` describing checksum and segmentation offload,
  so a guest can hand the host a 64 kB TCP segment with an unfinished
  checksum and let the host's NIC do the work. `vhost-net` goes further
  and moves the copying between the TAP device and the guest's virtio
  queues into a kernel thread, so that QEMU is no longer in the data
  path at all. `macvtap` (lab 10.3's device with a TAP-style character
  device, `/dev/tapN`) attaches a guest straight to a physical NIC
  without a bridge.
- In a disassembler: the same `/dev/net/tun` string and ioctl
  0x400454ca as for TUN, with flag value 2 in `ifr_flags`. Emulators
  and "virtual switch" daemons in appliances do this; the frames they
  read begin with a MAC address, so the parsing code that follows
  starts with comparisons of 6-byte values and a 16-bit load at offset
  12.
- To attach a firmware image under QEMU to a lab network:
  `-netdev tap,id=n0,ifname=tap0,script=no,downscript=no -device
  virtio-net-device,netdev=n0` (the device model depends on the board),
  after creating tap0 with `ip tuntap add dev tap0 mode tap` and
  enslaving it to the bridge. QEMU attaches to the persistent device
  with the same `TUNSETIFF`.

## Lab

```
 h1 10.10.2.11 ---- +---------+
                    |   sw1   | ---- tap0 ==== taphost (address and MAC: `netlab status`)
 h2 10.10.2.12 ---- +---------+
```

sw1 is a bridge (`br0`) in its own namespace. You write `taphost`, which
creates tap0 there and is a host with the IP and MAC address
`netlab status` shows for this run. The same output gives the commands
to run it and to plug tap0 into the bridge.

1. **Implement `tap_open()`.** Build, run the program on sw1, and look
   at tap0: `ip -d link show tap0`. Compare link type, flags and address
   with tun0 from lab 10.1. Enslave it to br0 and bring it up.
2. Add a temporary hex dump of the first 14 bytes of each frame read.
   Ping the new host's address from h1 (it will fail). What does the
   program receive, to which destination address, and how long is the
   frame? Leave it running a minute: what else turns up?
3. **Implement `handle_arp()`.** Ping again from h1: still no answer,
   but `ip neigh` on h1 now shows the entry. Run
   `bridge fdb show br br0` on sw1: on which port did the switch learn
   your MAC, and from which frame?
4. **Implement `handle_ip()`.** Ping from h1 and h2.
5. Capture on h1 while pinging and compare the Ethernet source address
   of the replies with tap0's own address from step 1.
6. Does your program answer an ARP request for another address, for
   example h2's? What would happen to h1's traffic for h2 if it did?
   Make sure it does not.
7. The bridge floods unicast frames for destinations it has not learned
   to all ports, so frames for other stations do reach your descriptor
   now and then. What must a host do with an echo request that carries
   its IP address but another station's destination MAC? Make sure your
   program does that.
8. Stop the program. What happens to tap0, to the bridge port, and to
   the FDB entry?

Then run `netlab check`. The check starts your program itself and plugs
tap0 into the bridge.

## Review questions

<details><summary>A VM is attached to a host bridge through a TAP device. The VM's NIC has MAC address 52:54:00:12:34:56; `ip link show tap0` on the host shows fe:54:00:aa:bb:cc. Which address do other hosts see for the VM, and what is the other one for?</summary>

They see 52:54:00:12:34:56: it is the source address the guest writes
into its frames, which QEMU passes unchanged to the descriptor, and
which the bridge learns on port tap0. The address shown by
`ip link show tap0` belongs to the host kernel's end of the device and
would only appear on the wire if the host kernel itself sent frames out
of tap0, which an enslaved bridge port never does. (It can influence
which MAC address the bridge device takes for itself, which is why
tools pick a high one for it.)
</details>

<details><summary>Nobody configured the new host's IP address on any interface, yet h1 can ping it. What makes an address "belong" to a host on an Ethernet?</summary>

Answering ARP for it. A sender on the same subnet has no other way to
find the station for an address than to ask the segment and believe the
reply. Whoever answers gets the frames. Assigning an address with `ip
addr add` is, towards the neighbours, just telling the kernel to answer
such requests. This is also why ARP spoofing needs nothing but the
ability to send frames.
</details>

<details><summary>Why does a TAP-based program see traffic that is not addressed to it, and why does a TUN-based one not?</summary>

A TAP device is a port on an Ethernet segment. Broadcast and multicast
frames, and unicast frames whose destination the bridge has not learned,
are flooded to every port, and the descriptor returns everything
transmitted on the interface. Filtering by destination address, which a
hardware NIC does before the host ever sees a frame, is the program's
job. A TUN device only gets what the routing table sent to it: packets
whose destination lies behind that interface.
</details>

<details><summary>After your program has been silent for ten minutes, the first ping to it is seen by h2 as well (in a capture). Why?</summary>

The bridge's forwarding entry for the program's MAC address aged out
(300 seconds by default), since entries are only refreshed by frames
*from* that address. h1 still has a neighbour entry or re-resolves it;
either way the unicast echo request reaches the bridge with a
destination the bridge no longer knows, and is flooded to all ports,
including h2's. The program's reply teaches the bridge again, and the
following requests go to tap0 only.
</details>

<details><summary>When would you choose a TAP device over a TUN device for a VPN, and what does it cost?</summary>

When the remote side must be on the same layer-2 segment: it needs an
address from the local DHCP server, uses broadcast or multicast
discovery (lab 7.5), or speaks something other than IP. The cost is 14
bytes more per packet, and that the tunnel now carries every broadcast
and flooded frame of the LAN, ARP for every remote host, and all the
failure modes of a large flat Ethernet, loops included. Routed (TUN)
VPNs scale and fail better, which is why they are the default.
</details>

## Going deeper

- `Documentation/networking/tuntap.rst`
- `drivers/net/tun.c` (the `IFF_TAP` branches), `net/ethernet/eth.c`
  (`eth_type_trans`), `net/bridge/br_fdb.c`
- QEMU's `net/tap.c` and `net/tap-linux.c`: a production user of
  everything in this lesson, including `IFF_VNET_HDR` and multiqueue
- `drivers/vhost/net.c`, and `macvtap` (`drivers/net/macvtap.c`,
  `drivers/net/tap.c`)
- virtio-net in the virtio specification: the guest's side of the same
  frames
- `man 8 ip-tuntap`
