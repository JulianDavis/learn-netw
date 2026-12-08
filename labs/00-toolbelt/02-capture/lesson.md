# 0.2 Watching the wire with tcpdump

## Why this matters

For the rest of the course the loop is: predict what will be on the wire, then
look. tcpdump is the tool you will have on almost any embedded target, often
when nothing else is available, so it is worth being fluent in it before
reaching for Wireshark.

## Concepts

The flags you will use constantly:

| Flag | Effect |
|---|---|
| `-i eth0` | interface to capture on (`-i any` for all, with a different link header) |
| `-n` | do not resolve names. Always use it; DNS lookups stall the output |
| `-e` | print the Ethernet header (MACs, EtherType, length) |
| `-x` / `-xx` | hex dump of the packet / including the link-layer header |
| `-X` / `-XX` | same, with ASCII alongside |
| `-c N` | stop after N packets |
| `-l` | write each line as soon as it is printed (see below). Use it for every live capture |
| `-w f.pcap` / `-r f.pcap` | write raw packets to a file / read them back |
| `-p` | do not put the interface into promiscuous mode (lab 1.3) |

After the flags comes a **filter expression**: `arp`, `icmp`, `host 10.0.1.2`,
`ether src 02:00:00:00:01:00`, `udp port 53`, joined with `and` / `or` / `not`.
tcpdump compiles this into a BPF program that the kernel runs per packet, so
only matching packets are copied to userspace. `tcpdump -d 'arp'` prints the
compiled program; it is a tiny register machine you can read like assembly.

**Why `-l`.** tcpdump prints through C stdio, and stdio chooses how to
buffer stdout when it is first written to: if it can establish that file
descriptor 1 is a terminal it writes at every newline, otherwise it collects
a few kilobytes first. When stdout is not a terminal, or the process is not
allowed to find out, the packets of a quiet network stay in that buffer, and
the capture seems dead until Ctrl-C makes tcpdump exit and write them all at
once. `-l` makes stdout
line-buffered whatever it is connected to. The captures in this course all
carry it, so that they behave the same in any terminal and in a pipe
(`tcpdump -l ... | grep ...`). Lab 1.2 comes back to this buffer, because
your own programs have it too.

What `-e` prints for one frame:

```
02:00:00:00:01:00 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.0.1.2 tell 10.0.1.1, length 28
  source MAC          destination MAC      EtherType          frame bytes                                    payload bytes
```

## In the kernel and in C

- tcpdump opens an `AF_PACKET` socket (via libpcap). You will write code against
  that socket type directly in module 1.
- **Where the tap sits** decides what you see. On receive, packet sockets are
  fed from `__netif_receive_skb_core`, *before* the IP stack and netfilter. On
  transmit they are fed from `dev_queue_xmit_nit`, *after* routing and
  netfilter, just before the driver. So a packet your firewall drops on input
  still shows in tcpdump, and a packet it drops on output does not.
- `-l` is one libc call: `setlinebuf(stdout)`, which is
  `setvbuf(stdout, NULL, _IOLBF, 0)`. Without it glibc decides on the first
  write, in `_IO_file_doallocate()`: it calls `fstat(1)`, and only if that
  succeeds and reports a character device that is a terminal does it set
  line buffering. If `fstat()` fails, or reports a pipe or a file, stdout
  gets a block buffer that is written when full or at exit.
- A case of `fstat()` failing on a perfectly good terminal, met while this
  course was written: `ip netns exec` starts its command in a new mount
  namespace, and a terminal opened before that has no path name inside it.
  Debian confines tcpdump with an AppArmor profile, AppArmor decides by path
  name, and it refused the call. The kernel log said `apparmor="DENIED"
  operation="getattr" info="Failed name lookup - disconnected path"
  name="dev/pts/4"`. tcpdump printed nothing until it exited, while
  `test -t 1` in the same shell said stdout was a terminal. `netlab sh`
  now opens the terminal again from inside the namespace
  (`lib/netlab/ttyexec.py`); a bare `ip netns exec h2 tcpdump ...` gets no
  such help, which is one more reason for the `-l`.
- The filter is attached with `setsockopt(SO_ATTACH_FILTER)`, taking a
  `struct sock_fprog` that points at an array of `struct sock_filter`
  `{ u16 code; u8 jt; u8 jf; u32 k; }`. Arrays of those 8-byte records are easy
  to spot in firmware, and they tell you exactly which traffic a binary cares about.

## Lab

```
   h1 eth0 10.0.1.1/24 ================ eth0 10.0.1.2/24 h2
```

IPv6 is disabled in these nodes to keep the capture quiet.

1. Open two terminals. In one: `netlab sh h2`, then
   `tcpdump -l -i eth0 -n -e`. Stop a capture with Ctrl-C.
2. In the other, make sure h1 has no cached neighbour entry, then send one ping:

   ```
   netlab sh h1 ip neigh flush dev eth0
   netlab sh h1 ping -c 1 10.0.1.2
   ```
3. **Before** you look at the capture, write down what frames you expect, in
   order, and who sends each. Then compare. You should see four frames (plus,
   a few seconds later, possibly two more; question 3 below).
4. Repeat with `-xx` and find the EtherType bytes in the hex dump.
5. Run `tcpdump -l -i eth0 -n -e icmp` and ping again. Then try
   `tcpdump -d icmp` and read the BPF program.

`netlab check` asks you questions about what you saw.

## Review questions

<details><summary>Why does an ARP exchange come before the first echo request?</summary>

h1 knows the destination IP is on its own subnet, so it must put h2's MAC in
the Ethernet header, and it does not know it yet. The kernel queues the ICMP
packet, broadcasts an ARP request, and sends the queued packet when the reply
arrives. Module 3 covers this in detail.
</details>

<details><summary>The echo request frame is 98 bytes. Account for every byte.</summary>

14 Ethernet header + 20 IPv4 header + 8 ICMP header + 56 bytes of ping payload.
The 4-byte frame check sequence (FCS) is on a real wire but is stripped by the
NIC before the kernel sees the frame, so captures do not include it.
</details>

<details><summary>A few seconds after the ping, h2 sends its own ARP request to h1, unicast. Why?</summary>

h2 learned h1's MAC passively from the request, but has not confirmed that it
works in the h2-to-h1 direction. When the entry goes stale the kernel verifies
it with a unicast probe before trusting it again. This is neighbour
unreachability detection, covered in module 3.
</details>

<details><summary>You add an nftables rule on h2 that drops all incoming ICMP. Does tcpdump on h2 still show the echo requests?</summary>

Yes. The packet socket tap is before netfilter on the receive path. You would
see requests arriving and no replies leaving.
</details>

## Going deeper

- `man tcpdump`, `man 7 pcap-filter`, `man 7 packet`
- `net/core/dev.c`: `__netif_receive_skb_core`, `dev_queue_xmit_nit`
