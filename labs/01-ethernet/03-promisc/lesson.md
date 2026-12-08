# 1.3 NIC filters, promiscuous mode and offloads

## Why this matters

"Put the interface in promiscuous mode" is advice everyone repeats and few can
explain: what it changes, where, and why a capture sometimes works without it
and sometimes shows nothing with it. The same goes for offloads, which make
captures on a device disagree with what is on the wire. For security work you
also want to know how visible a sniffer is on a host, and how unreliable the
usual check for one is.

## Concepts

**The receive filter.** A real NIC does not hand every frame on the wire to
the host. Its MAC filter passes only:

- frames to its own unicast address, plus any secondary unicast addresses
- broadcast
- multicast addresses on its list (often a hash filter, so some unwanted
  groups leak through and software re-checks)
- all multicast, if `IFF_ALLMULTI` is set
- **everything**, if `IFF_PROMISC` is set

Promiscuous mode is nothing more than "turn the hardware filter off".

**Software checks again.** Whatever the NIC lets through, `eth_type_trans()`
still classifies it (lab 1.2). A frame to someone else's MAC is marked
`PACKET_OTHERHOST`, and `ip_rcv()` drops such packets as its first act
(`arp_rcv()` does the same). So promiscuous mode makes frames *visible to
taps*; it does not make the host answer for other machines.

**veth has no filter.** A veth device delivers every frame its peer transmits.
A packet socket on veth therefore sees `otherhost` frames whether or not
promiscuous mode is on. Your lab 1.2 sniffer already did: it printed an
`otherhost` line without ever asking for promiscuous mode. On a real NIC that
frame would have stopped in hardware.

**Promiscuous mode only matters if the frames reach your port.** A switch
sends unicast only to the port where the destination lives, so a promiscuous
NIC on a switched network sees little that it would not see anyway:
broadcast, multicast, and unicast the switch has to flood because it does not
know the destination. To see other hosts' traffic you need a hub, a mirror
port, or a switch that is flooding. This lab's switch has learning turned off,
which makes it a hub.

**Two ways to be promiscuous, and only one is visible.** The kernel keeps a
reference count, `dev->promiscuity`. Anything that needs the filter off
increments it: a packet socket, a bridge taking the device as a port, macvlan
in some modes. The device is promiscuous while the count is above zero.
Separately, an administrator can request it with `ip link set eth0 promisc on`.
The `PROMISC` flag that `ip link` and `ifconfig` print reflects **only the
administrator's request**. A sniffer that uses the reference count leaves that
flag clear. What does give it away:

- `ip -d link show eth0` prints `promiscuity N`
- the kernel log: a line for the device ending in `entered promiscuous mode`
  (and `left promiscuous mode` when the count returns to zero)

So "no PROMISC flag" does not mean "nobody is sniffing", and on veth, on a
mirror port, or for the host's own traffic, a sniffer does not need
promiscuous mode at all.

**Offloads: why captures lie.** Modern NICs do work the stack used to do, and
the capture tap sits between the two.

| Offload | What happens | What a capture on that host shows |
|---|---|---|
| TX checksum | stack leaves the TCP/UDP checksum unfinished, NIC fills it in | outgoing packets with "bad checksum" |
| TSO / GSO | stack sends one huge TCP segment, NIC or the last stack layer cuts it to MTU size | outgoing frames far larger than the MTU |
| GRO / LRO | consecutive received segments are merged before the stack sees them | incoming frames far larger than the MTU, fewer than were sent |

None of these are errors. `ethtool -k eth0` lists the state of each offload
and `ethtool -K eth0 tx off tso off gso off gro off` turns them off when you
need the capture to match the wire. On routers with hardware flow offload the
effect is stronger still: forwarded packets bypass the CPU, and tcpdump shows
only the first few packets of each flow (module 15).

## In the kernel and in C

- The stack keeps the address lists in `dev->uc` and `dev->mc` and calls the
  driver's `ndo_set_rx_mode()` whenever they or the flags change. That
  callback programs the hardware filter. In a driver, it is the function that
  tests `dev->flags & IFF_PROMISC` and writes a "receive control" register.
  `ip maddr show` prints the multicast list.
- `dev_set_promiscuity(dev, +1 / -1)` adjusts the count. When it crosses zero
  it sets or clears `IFF_PROMISC` in `dev->flags` and logs the message above.
  `dev_get_flags()`, which is what userspace is shown, masks that bit out and
  substitutes the one from `dev->gflags`, which only `ip link set promisc`
  (or `SIOCSIFFLAGS`) changes. That substitution is the whole reason the flag
  is unreliable.
- A packet socket asks for it like this:

  ```c
  struct packet_mreq mr = {
      .mr_ifindex = ifindex,
      .mr_type    = PACKET_MR_PROMISC,   /* 1; PACKET_MR_ALLMULTI is 2 */
  };
  setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr));
  ```

  `SOL_PACKET` is 263 (`0x107`) and `PACKET_ADD_MEMBERSHIP` is 1. The kernel
  drops the reference when the socket closes, however the process dies.
  libpcap uses this. The older method, reading the flags with `SIOCGIFFLAGS`
  (`0x8913`) and writing them back with `IFF_PROMISC` (`0x100`) set via
  `SIOCSIFFLAGS` (`0x8914`), leaves the interface promiscuous for good if the
  program crashes. Both patterns are easy to recognise in a binary.
- Transmit checksum offload is `skb->ip_summed == CHECKSUM_PARTIAL` with
  `csum_start` / `csum_offset` telling the device where to write. On receive,
  `CHECKSUM_UNNECESSARY` means "the hardware already verified it".

## Lab

```
            h1 10.1.3.1          h2 10.1.3.2          h3 10.1.3.3
               | eth0               | eth0               | eth0
               | p1                 | p2                 | p3
           +---+--------------------+--------------------+---+
           |        sw1: bridge br0, learning off (a hub)    |
           +--------------------------------------------------+
```

1. `netlab sh sw1 ip -d link show p1`. Find `promiscuity` and explain the value.
2. On h3: `tcpdump -l -p -i eth0 -n -e icmp` (`-p` means *do not* enable
   promiscuous mode). Ping h2 from h1. You see the traffic anyway. Why? Does
   h3 reply to any of it?
3. Copy your lab 1.2 `sniff.c` into this directory, replacing the stub, and
   add an option: `sniff -p IFACE` enables promiscuous mode with
   `PACKET_ADD_MEMBERSHIP` before the receive loop. `sniff IFACE` must behave
   as before.
4. Run `sniff -p eth0` on h3. In another terminal on h3 compare
   `ip link show eth0`, `ip -d link show eth0` and `dmesg | tail -3`.
5. With sniff still running: `ip link set eth0 promisc on`. Look at both
   outputs again, then kill sniff, look again, and finally `promisc off`.
   Predict the `promiscuity` value at each step.
6. Offloads. On h1 run `ethtool -k eth0 | grep -E 'checksum|segmentation|receive-offload'`.
   Then `tcpdump -l -i eth0 -n -vv udp` on h1, and in a second h1 shell send a
   datagram with bash: `echo hi > /dev/udp/10.1.3.2/9`. Look at what tcpdump
   says about the UDP checksum. Run `ethtool -K eth0 tx off` and repeat.

Then run `netlab check`.

## Review questions

<details><summary>You run tcpdump on a laptop plugged into an office switch and see only your own traffic plus broadcasts. Promiscuous mode is on. What is wrong?</summary>

Nothing. The switch never sends other hosts' unicast to your port, so there is
nothing for the NIC to let through. You need a mirror port, a tap, or to be
the device the traffic flows through.
</details>

<details><summary>A host-hardening script greps `ip link` for PROMISC to detect sniffers. Why is that weak?</summary>

The flag shows only promiscuity requested with `ip link set promisc on`.
tcpdump, libpcap and anything using `PACKET_MR_PROMISC` raise the reference
count without setting it. Check `promiscuity` in `ip -d link` and the kernel
log instead, and remember that a sniffer needs no promiscuity at all to see
the host's own traffic.
</details>

<details><summary>h3 receives a frame addressed to h2's MAC carrying an IP packet for h3's own IP address. Does h3's IP stack accept it?</summary>

No. `pkt_type` is decided from the Ethernet destination alone, and `ip_rcv()`
drops `PACKET_OTHERHOST` before looking at the IP header.
</details>

<details><summary>A capture on a server shows it sending 16 KiB TCP frames on a 1500-byte MTU link. Is the capture wrong?</summary>

It is accurate for where it was taken. With TSO/GSO the stack hands down one
large segment and segmentation happens below the tap. On the wire there are
MTU-sized frames. Disable the offloads, or capture on another machine, to see
them.
</details>

<details><summary>Why is PACKET_ADD_MEMBERSHIP safer than setting IFF_PROMISC with SIOCSIFFLAGS?</summary>

It is reference counted per socket and released by the kernel on close, so
two sniffers do not fight and a crash cannot leave the interface promiscuous.
The ioctl method is a read-modify-write of a shared flag with no owner.
</details>

## Going deeper

- `man 7 packet` (`PACKET_ADD_MEMBERSHIP`, `struct packet_mreq`), `man 8 ethtool`
- `net/core/dev.c`: `__dev_set_promiscuity()`, `dev_get_flags()`, `__dev_set_rx_mode()`
- `net/ipv4/ip_input.c`: the `PACKET_OTHERHOST` test at the top of `ip_rcv_core()`
- `net/packet/af_packet.c`: `packet_mc_add()`, `packet_dev_mc()`
- `Documentation/networking/segmentation-offloads.rst`, `checksum-offloads.rst`
- Any small driver's `ndo_set_rx_mode`, e.g. `drivers/net/ethernet/realtek/8139too.c` (`__set_rx_mode`)
