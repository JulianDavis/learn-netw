# 6.6 Break/fix: the service is up but clients cannot use it

## Why this matters

"The service is running, I checked" and "I cannot connect" are both true
more often than either side likes. The process exists, `ss` shows a
listening socket, the logs are clean, and clients still get refused, wait
seconds for a connection, or connect and then hang. None of the three
faults in this lab is in the application's logic, none is on the path, and
each is visible in a place the application's author rarely looks: the
address a socket is bound to, a queue inside the kernel, and the two
packets of the handshake. They are everyday faults on servers and on
embedded devices alike, and the lab does not tell you which server has
which.

## Concepts

**Start from what the client sees.** Lab 6.2's three endings narrow the
search before you log in anywhere:

| Client's experience | On the wire | Look at |
|---|---|---|
| refused at once | SYN answered by RST | is anything listening on *that address* and port |
| connects, but sometimes only after 1 s or more | SYN unanswered, retransmitted | queues on the server |
| connects, short exchanges work, large ones hang | data segments unanswered, retransmitted | packet sizes: MSS and MTU |

A capture on the client and one on the server, side by side, settle most
cases: what left one and never arrived at the other, or arrived and was
never answered.

**Bound to which address?** `bind()` takes an address as well as a port. A
socket bound to `0.0.0.0` (`INADDR_ANY`) accepts connections to every
address of the host. One bound to a specific address accepts only
connections to that address, and for a client using any other address of
the host there is no listener: its SYN gets a RST. `127.0.0.1` is the
frequent case, since many services ship configured to listen on loopback
only, which is a sensible default and a recurring surprise. The service
then works when tested on the machine itself and is "down" for everybody
else. `ss -ltn` shows the bound address in the `Local Address:Port`
column; read it before anything else.

**Two queues behind a listening socket.** Lab 6.3 showed the first:
half-open connections that wait for the client's final ACK. The second is
the **accept queue**: connections whose handshake is complete and that
wait for the application to call `accept()`. Its length is limited by the
second argument of `listen()`, the *backlog*, capped by
`net.core.somaxconn`.

When the accept queue is full, Linux drops incoming SYNs for that listener
without a word. The client's kernel retransmits after a second, and by
then there may be room. So the symptom is not failure but **delay in
whole seconds**: most connections take milliseconds, some take 1.0 s, a
few 2 or 3 s, and under enough load some time out. It looks like packet
loss, and in a sense it is, except that the "loss" happens inside the
server.

```
# ss -ltn
State   Recv-Q  Send-Q  Local Address:Port
LISTEN  0       128     0.0.0.0:8080
```

For a listening socket `Send-Q` is the backlog and `Recv-Q` the number of
connections waiting in the accept queue right now. The drops are counted:
`nstat -az TcpExtListenOverflows TcpExtListenDrops`.

A queue fills when connections arrive faster than the application accepts
them: a burst of clients, or an application that does slow work between
two `accept()` calls. A larger backlog absorbs bursts; it does not make a
slow server fast.

**An MSS that is not true.** Each side announces the largest segment it
can receive (lab 6.2), normally derived from its interface: MTU minus 40.
The peer believes it. If the announcement is larger than what the
interface really accepts, the peer sends segments the interface discards
on arrival, as oversized frames: no ICMP, no RST, nothing. Small exchanges
fit and work; the first full-sized segment vanishes, is retransmitted and
vanishes again.

This is the black hole of lab 4.6 with the narrow point at the very end of
the path, at the server's own interface, and with the server itself giving
the wrong information. It happens when the MTU of one end of a link is
changed and the other is not (a VM's virtual NIC, a jumbo-frame setting
applied to half a segment), or when a route carries an explicit `advmss`
that no longer matches the interface under it. The evidence: the MSS in
the server's SYN-ACK, the MTU in `ip link show`, the route in
`ip route show`, and the receive-drop counter in `ip -s link show`.

Lowering the client's MTU or adding a client-side route with a smaller MTU
would hide the problem for that one client. The fix belongs where the
wrong information comes from.

**Reloading a daemon.** By convention a daemon re-reads its configuration
when it receives `SIGHUP`. The services in this lab follow it: edit the
config file, then `pkill -HUP -f <config file>`. Each writes a line to
`/run/netlab/<server>-web.log` when it starts listening.

## In the kernel and in C

- `listen(fd, backlog)` → `__sys_listen()` caps the value at
  `net.core.somaxconn` and `inet_listen()` stores it in
  `sk->sk_max_ack_backlog`. Calling `listen()` again on a socket that is
  already listening only updates that limit, which is how a daemon can
  change its backlog without closing the port.
- `sk_acceptq_is_full()` compares `sk->sk_ack_backlog` with the limit. In
  `tcp_conn_request()` a SYN that finds the accept queue full is dropped
  and counted in `LINUX_MIB_LISTENOVERFLOWS`; `tcp_v4_syn_recv_sock()`
  makes the same test when the final ACK arrives and counts
  `LISTENOVERFLOWS` and `LISTENDROPS`. With
  `net.ipv4.tcp_abort_on_overflow` set to 1 the kernel answers such an ACK
  with a RST instead, so that the client fails fast.
- `ss` gets `Recv-Q` and `Send-Q` of a listener from `sk_ack_backlog` and
  `sk_max_ack_backlog`. The counters are in the `TcpExt:` lines of
  `/proc/net/netstat`.
- An incoming SYN is matched to a listener by `__inet_lookup_listener()`,
  which scores candidates: a socket bound to the exact destination address
  beats one bound to the wildcard, and a socket bound to a different
  address does not match at all. No match ends in `tcp_v4_send_reset()`.
- The MSS a host announces is computed in `tcp_advertise_mss()` from
  `dst_metric_advmss()`. A route without an explicit metric yields
  `ipv4_default_advmss()`: the device MTU minus 40. A route with
  `advmss N` (`RTAX_ADVMSS`) yields N, whatever the device says.
- On the receiving side a frame longer than the device's MTU allows never
  reaches IP. For veth the test is `is_skb_forwardable()` in
  `dev_forward_skb()`, and the frame is counted in the receiving device's
  `rx_dropped`; a physical NIC discards it in hardware or in the driver
  and counts a length error (`ethtool -S`).
- This lab's client has `gso_max_segs 1` set on its interface, so that
  every TCP segment is a packet of its own (lab 1.3). With segmentation
  offload on a veth pair, a batch of segments travels as one oversized
  buffer and the size check you are investigating would not see the
  individual packets.
- In a disassembler: the `sockaddr_in` passed to `bind()` tells you who
  can reach the service. `sin_addr` of four zero bytes is `INADDR_ANY`;
  `7f 00 00 01` is loopback (the constant 0x7f000001 passed through
  `htonl`, or 0x0100007f stored directly on a little-endian target). An
  address parsed from a configuration string with `inet_pton()` or
  `inet_addr()` means the choice is in a file. The second argument of
  `listen()` is usually a literal: 5 is the old textbook value, 128 the
  old `SOMAXCONN`, 511 is nginx; a 1 or a 0 is worth a note in your
  report.

## Lab

```
 c1 .10 --+
          |          +-- s1 .21
          +-- sw1 ---+-- s2 .22
                     +-- s3 .23
              10.6.6.0/24
```

Three servers run the same service on TCP port 8080: it greets with one
line and then echoes what it receives. It handles one new connection every
30 ms. All interfaces on this LAN are supposed to have MTU 1500.

The service is configured by a file and reloads it on `SIGHUP`;
`netlab status` prints each server's config file and the test command. The
test opens 12 connections 5 ms apart, sends 20000 bytes on each, expects
them back, and demands that every connection finishes within 0.8 s. You
can pass a different number of connections and of bytes as two more
arguments.

Each server has one fault, and no two have the same one.

1. Run the test against each server and describe each failure in the
   terms of the table in Concepts, before logging in to any server.
2. For each server, capture on c1 and on the server during one test run
   and find the first packet that is not answered the way it should be.
3. On each server, look at `ss -ltn`, `ip link show`, `ip route show`,
   `ip -s link show dev eth0` and `nstat -az | grep -i listen`. Run the
   test again and see which numbers move.
4. Vary the test: 2 connections instead of 12; 500 bytes instead of 20000.
   Which server stops failing in which variation, and what does that tell
   you?
5. Fix each server at the cause. c1 is correct: do not change its MTU or
   its routes.
6. Run the test against all three once more.

Then run `netlab check`.

## Review questions

<details><summary>A service answers `curl localhost:8080` on the server itself and refuses connections from every other machine. Name two causes and how to tell them apart in one command each.</summary>

The service is bound to 127.0.0.1: `ss -ltn` shows `127.0.0.1:8080`
instead of `0.0.0.0:8080` or `*:8080`. Or a firewall on the server rejects
the port from outside with a RST: `ss -ltn` looks right, and the firewall
rules (`nft list ruleset`) show the reject. A capture on the server
distinguishes them too: in the first case the server's own TCP sends the
RST; in the second a rule does. Either way the client's experience is the
same, which is why you look at the server.
</details>

<details><summary>A monitoring graph shows that 2% of requests to a service take almost exactly 1 second longer than the rest. What do you check first?</summary>

The accept queue. Extra latency in multiples of one second is the
signature of a retransmitted SYN, and a SYN that was dropped although the
network is healthy was most likely dropped by a full accept queue. Check
`nstat -az TcpExtListenOverflows` for a rising count and `ss -ltn` for the
backlog (`Send-Q`) and the current queue (`Recv-Q`). Then decide whether
the backlog is merely too small for bursts or the application accepts too
slowly.
</details>

<details><summary>Raising the backlog from 1 to 128 fixed this lab's server. When would the same change fix nothing?</summary>

When connections arrive faster than the application accepts them on
average, not just in bursts. A queue only smooths peaks: with a sustained
overload it fills regardless of its size, and a longer queue then means
clients wait longer before they are served, possibly longer than their own
timeouts. The cure in that case is a faster accept path (more workers,
`SO_REUSEPORT`, not doing slow work between accepts) or shedding load.
</details>

<details><summary>How does this lab's MSS fault differ from the MTU black hole of lab 4.6, and why does ping not find either?</summary>

In lab 4.6 a device in the middle of the path carried less than the ends
assumed; both ends announced honest values for their own interfaces. Here
the narrow point is the server's own interface and the server announces a
value that contradicts it. In both cases a default ping is 84 bytes and
passes; only packets near the limit are dropped. `ping -M do -s <size>`
with a size above the real limit finds both.
</details>

<details><summary>Why is "lower the MTU on the client" a bad fix for the third server even though it makes the test pass?</summary>

It repairs one client. Every other client still believes the MSS the
server announces and still sends segments the server cannot receive. It
also leaves a host that knows about a fault of another host, which is the
kind of configuration nobody can explain a year later. The wrong
information originates at the server, so that is where it is corrected:
make the interface accept what is announced, or announce what the
interface accepts.
</details>

## Going deeper

- `man 2 listen` (the backlog and `somaxconn`), `man 2 bind`, `man 7 ip`
  (`INADDR_ANY`), `man 8 ss`
- `Documentation/networking/ip-sysctl.rst`: `somaxconn`,
  `tcp_abort_on_overflow`, `tcp_max_syn_backlog`, `tcp_mtu_probing`
- `net/ipv4/tcp_input.c` (`tcp_conn_request`), `net/ipv4/tcp_ipv4.c`
  (`tcp_v4_syn_recv_sock`), `net/ipv4/inet_hashtables.c`
  (`__inet_lookup_listener`), `net/ipv4/route.c` (`ipv4_default_advmss`)
- `man 8 ip-route` (`advmss`, `mtu`), and the `TCPMSS` target / `tcp
  option maxseg` in nftables: rewriting the MSS in passing SYNs, the usual
  repair when the narrow link belongs to someone else
- `ss -ltnp` to see which process owns a listener, `ss -tni` for the MSS a
  live connection is using
