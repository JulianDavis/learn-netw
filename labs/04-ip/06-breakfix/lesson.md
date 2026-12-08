# 4.6 Break/fix: it pings, but large transfers hang

## Why this matters

"The network is fine, I can ping it" is the most common wrong conclusion in
network debugging. A default ping is 84 bytes. It says nothing about whether
the path carries a 1500-byte packet, and a path that silently loses large
packets produces the strangest fault reports there are: logins work and file
copies hang, a web page loads its text and never its images, an SSH session
freezes the moment you run `ls -l` in a big directory. This is an **MTU black
hole**, and it appears wherever something on the path carries less than the
nodes next to it believe: tunnels, VPNs, PPPoE, carrier circuits, and badly
configured switches. This lab gives you one, plus a misaddressed host of the
kind lab 4.1 prepared you for. Nothing here tells you where the faults are.

## Concepts

**What makes a black hole.** Path MTU discovery (lab 4.4) needs two things:
the node that cannot forward a packet must *know* it is too big, and its ICMP
"fragmentation needed" must *reach* the sender. A black hole is what you get
when either fails:

- The device that drops the packet is not an IP node. A switch, a bridge or a
  carrier's layer-2 circuit that receives a frame larger than it can carry
  just discards it. It has no IP address, and it could not send ICMP if it
  wanted to. The routers at both ends have MTU 1500 configured and see
  nothing wrong.
- The router does send the ICMP error, and a firewall on the way back drops
  it ("ICMP is dangerous, block it all").

Either way the sender keeps retransmitting the same oversized packet into
silence.

**Why small things work.** A TCP connection opens with three small packets,
so `connect()` succeeds. Each side announces in its SYN the largest segment it
is prepared to receive, the **MSS** option, computed from its *own*
interface: 1500 - 20 (IP) - 20 (TCP) = 1460. Neither end knows anything about
the middle of the path. Requests, prompts and keystrokes are small and get
through. The first time either side has more than a packetful to send, it
sends a full 1500-byte packet with DF set, the packet vanishes, and the
connection stalls: TCP retransmits after its timeout, doubles the timeout,
and tries again, for minutes.

**Diagnosing by size.** The tool is `ping` with a chosen size and DF:

```
ping -c 2 -M do -s 1472 <destination>     # 1472 + 8 + 20 = a 1500-byte packet
```

| Result | Meaning |
|---|---|
| replies | the path carries 1500 bytes in both directions |
| `Frag needed and DF set (mtu = N)` from a router | a narrow link, but discovery works: not a black hole |
| `message too long, mtu=N` printed locally | this host already knows a smaller path MTU |
| silence, while a small ping is answered | a black hole |

With silence, bisect: try sizes between one that works and one that does not
until you know roughly where the limit is. Do not expect a round number; the
last few bytes depend on how the dropping device counts.

**Locating it.** Size alone does not say *where*. Walk the path: send the
large ping to each router in turn, nearest first. The first one that does not
answer is on the far side of the fault. Mind which address you ping. A router
answers for all of its addresses, whichever interface the request arrives on,
so pinging the address of a router's far interface does not test the link
behind it. To test a link, ping the address at its *other end*.

Then look at counters on both sides of the suspect link (`ip -s link show`):
a device that discards oversized frames usually counts them, as `dropped` or,
on real switches, as "giants" or "oversize".

**Things that hide the fault from you.**

- A host that has learned a smaller path MTU for a destination keeps it for
  ten minutes, builds smaller packets, and even advertises a smaller MSS on
  new connections to it. If you experiment, undo the experiment and test
  again, the test may pass on the strength of what the host still remembers.
  Run `ip route flush cache` on both end hosts before every test.
- Segmentation offload (lab 1.3) makes captures on the sending host show
  packets far larger than the MTU. The lab turns it off on the hosts so that
  what tcpdump shows is what went onto the wire.
- A black hole can be one-way. Upload and download are separate tests.

**Fixes and workarounds.** The fix is to make the configuration true: either
the link carries what the routers at its ends are configured for, or the
routers are configured for what the link carries. In the second case the
routers then know, send "fragmentation needed" themselves, and discovery
works for every host behind them. Everything else is a workaround that helps
some traffic and leaves the fault in place:

- lowering the MTU on an end host, or putting an `mtu` on its routes (fixes
  that host only);
- **MSS clamping**: a router rewrites the MSS option in passing SYNs to a
  smaller value (fixes TCP only, and only through that router);
- `net.ipv4.tcp_mtu_probing` (0 by default): lets TCP itself conclude from
  repeated timeouts that the path is narrower, and try smaller segments
  (RFC 4821). Useful on a host that must survive other people's black holes.

**The second fault** in this lab is ordinary misaddressing on h2. Lab 4.1 gave
you the method: read the address and prefix, read the routes, ask
`ip route get` what the kernel would do, and look at the neighbour table to
see what it tried to resolve. Compare what you find with the plan below.

## In the kernel and in C

- TCP's side of the stall: `tcp_retransmit_timer()` (`net/ipv4/tcp_timer.c`)
  resends the oldest unacknowledged segment and doubles the timeout each time.
  `tcp_write_timeout()` decides when to give up, and with `tcp_mtu_probing`
  enabled it is where black-hole detection lowers the segment size. Watch it
  with `nstat -az TcpRetransSegs TcpExtTCPTimeouts`, and per connection with
  `ss -ti` (`mss`, `pmtu`, `retrans`).
- The MSS option is built in `tcp_syn_options()` from `tcp_advertise_mss()`,
  which starts from the MTU of the route to the peer. That is why a cached
  path MTU changes what a host advertises.
- In C: `TCP_MAXSEG` (`setsockopt(fd, IPPROTO_TCP, 2, ...)`) caps the MSS of a
  socket before `connect()`. `getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...)`
  fills a `struct tcp_info` whose `tcpi_snd_mss`, `tcpi_pmtu` and
  `tcpi_total_retrans` are the numbers `ss -ti` prints.
- Where the lab's frames die: the circuits are bridges joined to the routers
  by veth pairs. `veth_xmit()` hands each frame to its peer through
  `dev_forward_skb()`, whose `is_skb_forwardable()` compares the frame's
  length with the *receiving* device's MTU, with a few bytes of allowance for
  a VLAN tag. Too long, and the frame is freed and counted as dropped on both
  ends of the pair. No IP code runs, so nothing can send ICMP.
- In a disassembler or a hex dump: the MSS option in a SYN is the four bytes
  `02 04 05 b4` (kind 2, length 4, value 1460). A different value there tells
  you the sender's MTU, or that something on the path rewrote it.

## Lab

```
 h1 --+
      +-- sw1 -- r1 ===wan1=== r2 ===wan2=== r3 ---------- srv
 h2 --+
     10.4.6.0/24    10.4.61.0/30   10.4.62.0/30   10.4.60.0/24
```

The addressing plan, as it is supposed to be. Every interface is supposed to
have MTU 1500.

| Node | Interface | Address | Default route |
|---|---|---|---|
| h1 | eth0 | 10.4.6.2/24 | via 10.4.6.1 |
| h2 | eth0 | 10.4.6.3/24 | via 10.4.6.1 |
| r1 | eth0 / eth1 | 10.4.6.1/24 / 10.4.61.1/30 | |
| r2 | eth0 / eth1 | 10.4.61.2/30 / 10.4.62.1/30 | |
| r3 | eth0 / eth1 | 10.4.62.2/30 / 10.4.60.1/24 | |
| srv | eth0 | 10.4.60.2/24 | via 10.4.60.1 |

`wan1` and `wan2` are layer-2 circuits between the routers. In the lab each is
a namespace containing a bridge `br0` with two ports, `p1` and `p2`. They have
no IP addresses, but you can enter them (`netlab sh wan1`) and look at their
interfaces, which is more than a carrier would let you do.

srv runs a test service. Port 9000 sends 300000 bytes to whoever connects.
Port 9001 reads 300000 bytes and then reports how many arrived. From bash on
h1:

```
timeout 5 cat </dev/tcp/10.4.60.2/9000 | wc -c
timeout 8 bash -c 'exec 3<>/dev/tcp/10.4.60.2/9001; head -c 300000 /dev/zero >&3; cat <&3'
```

The first prints the number of bytes downloaded. The second prints
`received 300000 bytes` when an upload succeeds.

**Fault 1: h1.** Users on h1 report that srv answers ping and accepts
connections, but transfers never finish.

1. Reproduce it with the two commands above. Confirm that an ordinary ping
   works.
2. Capture on h1 during a transfer (`tcpdump -l -n -i eth0 tcp`). Find the MSS
   in the SYNs, the first full-sized segment, and what happens to it.
3. Find out what size of packet gets through, and whether anybody sends an
   ICMP error about the ones that do not.
4. Find the link that loses them, with pings and with counters.
5. Fix it at the cause. h1 and srv are correct: leave their MTUs and routes
   alone.
6. Flush the route cache on h1 and srv and run both transfers again.

**Fault 2: h2.** h2 cannot reach srv at all. Find out why, and make h2 match
the plan.

Then run `netlab check`.

## Review questions

<details><summary>Why does the TCP handshake succeed across a path that cannot carry the connection's data?</summary>

SYN, SYN-ACK and ACK are 60 bytes or less. The MSS each side announces comes
from its own interface MTU, and nothing in the handshake tests whether a
packet of that size survives the path. The first full-sized segment is the
first test, and it fails silently.
</details>

<details><summary>A router's interface and the switch port it plugs into disagree about the MTU. Why does path MTU discovery not rescue the hosts?</summary>

Discovery depends on the node that drops the packet sending an ICMP error. The
router believes the packet fits and transmits it. The switch drops the frame,
and a switch is not an IP node: it sends no ICMP. The only node that could
have told the sender did not know.
</details>

<details><summary>You pinged r2's address 10.4.62.1 with a 1500-byte packet from h1 and got a reply. Which links did that test?</summary>

The LAN and wan1 only. `10.4.62.1` belongs to r2, and r2 answers for it as
soon as the request reaches r2, on whichever interface. The request never
crossed wan2. To test wan2 you must ping something beyond it, such as
`10.4.62.2`.
</details>

<details><summary>After a change, your large transfer works. Ten minutes later it hangs again. What happened?</summary>

During your experiments the host learned a smaller path MTU for the
destination (from an ICMP error, while some router knew the true size). It
kept sending small packets on the strength of that entry after you had put
the router back. The entry expired after `mtu_expires` (600 s) and the host
went back to 1500-byte packets. Flush the route cache before judging a fix.
</details>

<details><summary>An administrator "fixes" this by clamping the MSS on r1. What still breaks?</summary>

Everything that is not TCP through r1: large UDP datagrams with DF, such as
some VPN and DNS traffic, ICMP, and TCP connections that enter the path
somewhere else. The link still silently loses large packets; one protocol
has merely been told to avoid sending them.
</details>

## Going deeper

- RFC 2923 (TCP problems with path MTU discovery), RFC 4821 (packetization
  layer path MTU discovery), RFC 8899 (the same for datagram transports),
  RFC 6691 (what the MSS option means)
- `man 7 tcp` (`TCP_MAXSEG`, `TCP_INFO`, `tcp_mtu_probing`), `man 8 ss`
- `net/ipv4/tcp_timer.c`, `net/ipv4/tcp_output.c` (`tcp_mtu_probe`),
  `net/core/dev.c` (`is_skb_forwardable`), `drivers/net/veth.c`
