# 6.4 Reliability and flow control

## Why this matters

IP loses, delays, duplicates and reorders packets. TCP hides all of that
from the application, and the price is time: when a network misbehaves, a
TCP connection does not fail, it gets slow. "The upload takes four minutes
instead of four seconds" is how one percent of packet loss or a full
receive buffer presents itself, and the application's log says nothing.
The evidence is in the capture (duplicate ACKs, retransmissions, a window
of zero) and in the kernel's per-connection counters, which `ss -ti` prints
if you know how to read the line. This lab makes a path slow and lossy on
purpose so that you see each symptom with a known cause.

## Concepts

**Acknowledgement and retransmission.** The receiver's ACK number says
"I have every byte before this one". The sender keeps a copy of everything
not yet acknowledged and a timer. If the timer (the **RTO**,
retransmission timeout) expires, the oldest unacknowledged segment is sent
again and the timeout doubles. ACKs are cumulative, so a lost ACK is
repaired by the next one: loss hurts the data direction far more than the
ACK direction.

**Measuring the path.** The RTO must be longer than a round trip, or good
segments get retransmitted, but not much longer, or every loss costs a
long pause. The sender measures the round-trip time continuously (with the
timestamp option, on every ACK), keeps a smoothed average and a variance
(`rtt:80.3/0.18` in `ss -ti`), and sets the RTO from both. Linux never lets
the variance term fall below 200 ms, so on a path with 80 ms round-trip
time the RTO is about 280 ms.

**Duplicate ACKs and fast retransmit.** Waiting for the timer is the slow
way. When a segment is lost but later ones arrive, the receiver answers
each of them with an ACK that still asks for the missing byte: a
*duplicate ACK*. Three of them are taken as proof that the segment is gone
rather than late, and the sender retransmits at once. With **SACK** the
duplicate ACKs also list the ranges that did arrive (option kind 5), so the
sender knows exactly which holes to fill:

```
ack 1001  sack 2449:3897       "still need 1001; I have 2449 to 3896"
```

Current Linux refines the counting rule with time (RACK: a segment is lost
if one sent sufficiently later has already been acknowledged) and probes
when the last segments of a burst go missing, where no duplicate ACKs can
follow. The timer remains the last resort; `TcpExtTCPTimeouts` counts how
often it was needed.

**Flow control: the receiver's window.** Every segment carries a window:
how many more bytes the sender of that segment can accept, which is the
free space in its receive buffer. The other side may not send beyond
`ack + window`. If the receiving application stops reading, its buffer
fills, the advertised window shrinks to **0**, and the sender stops, with
unsent data piling up in its own send buffer until `write()` blocks. That
is back-pressure, carried end to end by one 16-bit field.

A closed window has a trap: the ACK that reopens it could be lost, and
both ends would wait forever. So the sender runs the **persist timer**: at
growing intervals it sends a *window probe*, a segment that forces the
receiver to answer with its current window.

**Congestion control: the sender's window.** The network has no field to
say "slow down", so the sender infers it. It keeps a second limit, the
congestion window `cwnd`, counted in segments, and sends no more than the
smaller of the two windows. `cwnd` starts at 10, doubles every round trip
while all goes well (*slow start*), and is cut when loss is detected, down
to 1 after a timeout. `ss -ti` shows `cwnd` and `ssthresh`, the point where
doubling stops. The algorithm that grows the window after a cut is
pluggable; Linux's default is CUBIC. On a lossy link every loss is
mistaken for congestion, which is why 10% loss costs far more than 10% of
the throughput.

**Delayed ACKs.** A receiver need not acknowledge every segment at once.
It may wait a little (40 ms at least on Linux) for a second segment or
for data of its own to carry the ACK. This is the reason small
request/response exchanges sometimes show a mysterious 40 ms.

**Shaping a link with netem.** `tc qdisc ... netem` is a queueing
discipline that imitates a bad network on one interface, for the packets
that interface *sends*:

```
tc qdisc add dev eth1 root netem delay 40ms
tc qdisc change dev eth1 root netem delay 40ms loss 10%
tc qdisc show dev eth1
tc qdisc del dev eth1 root
```

It acts on one direction only. Delay on one interface of a router adds to
the round trip once; to delay both directions put a netem on both
interfaces. `change` replaces the whole parameter list, so name everything
you want to keep.

## In the kernel and in C

- The retransmission queue is a red-black tree of sk_buffs hanging off the
  socket (`sk->tcp_rtx_queue`); unsent data waits in `sk->sk_write_queue`.
  `tcp_ack()` (`net/ipv4/tcp_input.c`) processes every incoming ACK:
  removes acknowledged segments (`tcp_clean_rtx_queue()`), updates the RTT
  estimate (`tcp_rtt_estimator()`, then `tcp_set_rto()`), processes SACK
  blocks (`tcp_sacktag_write_queue()`) and decides about loss recovery
  (`tcp_fastretrans_alert()`).
- One timer per socket serves several purposes, selected by
  `icsk->icsk_pending`: `ICSK_TIME_RETRANS` (the RTO, handled in
  `tcp_retransmit_timer()`), `ICSK_TIME_PROBE0` (the persist timer,
  `tcp_probe_timer()` → `tcp_send_probe0()`), `ICSK_TIME_LOSS_PROBE`.
  `ss -o` prints which one is armed: `timer:(on,...)`, `(persist,...)`,
  `(keepalive,...)`, `(timewait,...)`.
- Constants in `include/net/tcp.h`: `TCP_RTO_MIN` (HZ/5, 200 ms),
  `TCP_RTO_MAX` (120 s), `TCP_TIMEOUT_INIT` (1 s, used before any RTT
  sample exists), `TCP_INIT_CWND` (10), `TCP_DELACK_MIN` (HZ/25).
- A connection that keeps timing out is abandoned after
  `net.ipv4.tcp_retries2` (15) consecutive retransmissions of the same
  data, a quarter of an hour or more. `TCP_USER_TIMEOUT` sets a time limit
  per socket instead.
- The advertised window is computed by `tcp_select_window()` from the
  receive buffer (`sk_rcvbuf`, which grows automatically within
  `net.ipv4.tcp_rmem`). The send buffer is governed by `tcp_wmem`. Setting
  `SO_RCVBUF` or `SO_SNDBUF` switches the automatic sizing off for that
  socket.
- Congestion control algorithms implement `struct tcp_congestion_ops`
  (`ssthresh`, `cong_avoid`, ...); `net.ipv4.tcp_congestion_control` names
  the default and `setsockopt(TCP_CONGESTION)` selects one per socket.
- What `ss -ti` prints is `struct tcp_info`, which any program can fetch
  with `getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...)`: `tcpi_rto`,
  `tcpi_rtt`, `tcpi_rttvar`, `tcpi_snd_cwnd`, `tcpi_retransmits`,
  `tcpi_total_retrans`, `tcpi_unacked`, `tcpi_lost`, `tcpi_sacked`.
- System-wide counters (`nstat`): `TcpRetransSegs`, `TcpExtTCPFastRetrans`,
  `TcpExtTCPSackRecovery`, `TcpExtTCPTimeouts`, `TcpExtTCPLossProbes`,
  `TcpExtTCPWinProbe`, `TcpExtTCPToZeroWindowAdv`.
- In a disassembler, socket options at level 6 (`IPPROTO_TCP`) give away
  how a program treats its connections: 1 `TCP_NODELAY` (send small writes
  at once instead of coalescing them), 3 `TCP_CORK`, 11 `TCP_INFO`,
  13 `TCP_CONGESTION`, 18 `TCP_USER_TIMEOUT`, and 4/5/6 the keepalive
  timing. At level 1 (`SOL_SOCKET`), 7 is `SO_SNDBUF`, 8 `SO_RCVBUF`,
  9 `SO_KEEPALIVE`. A firmware that sets a tiny `SO_RCVBUF` has chosen its
  own maximum throughput.

## Lab

```
 h1 .2 ---------- .1 r1 .1 ---------- .2 srv
     10.6.4.0/24          10.6.40.0/24
```

srv runs three services. Port 9000 sends 300000 bytes to whoever connects.
Port 9001 reads 300000 bytes and answers with one line. Port 9002 accepts
connections and never reads from them. From bash on h1:

```
time timeout 30 cat </dev/tcp/10.6.40.2/9000 | wc -c        # download
time head -c 300000 /dev/zero >/dev/tcp/10.6.40.2/9001      # upload
```

`nstat -n` resets nstat's memory; a plain `nstat` afterwards prints what
has changed since.

1. Ping srv from h1 and note the round-trip time; `netlab check` asks for
   it. (The first reply takes twice as long as the rest. `ip neigh` on r1
   before and after says why: think about which frames r1 had to send
   before it could forward that first packet.) Something on the path is
   slow. Find the qdisc responsible with
   `tc qdisc show` on r1. Which direction does it delay? Prove it with two
   captures on r1, one per interface, and the timestamps of one echo
   request and its reply.
2. **Checked task.** Delay the other direction by the same amount, so that
   the round trip doubles.
3. Upload, and while it runs look at `ss -ti dst 10.6.40.2` on h1 a few
   times. Read `rtt`, `rto`, `cwnd` and `bytes_acked`. How does the RTO
   relate to the RTT? How long does the transfer take, and how many round
   trips is that?
4. **Checked task.** Add 10% packet loss in the direction of srv, keeping
   the delay.
5. Run `nstat -n` on h1, start `tcpdump -lni eth0 tcp port 9001` there, and
   upload again. In the capture find a run of ACKs that all carry the same
   ACK number, the `sack` ranges in them, and the retransmission that
   follows. In `ss -ti` find `retrans`, `lost`, `sacked`, and watch `cwnd`.
   Afterwards read `TcpRetransSegs`, `TcpExtTCPFastRetrans` and
   `TcpExtTCPTimeouts` from `nstat`. How much longer did the upload take
   than in step 3?
6. Download instead. The loss now hits only the ACKs h1 sends. How much
   slower is the download than it would be without loss, and why so
   little?
7. Fill a connection nobody reads from:

   ```
   head -c 2000000 /dev/zero >/dev/tcp/10.6.40.2/9002 &
   ```

   Watch `tcpdump -lni eth0 tcp port 9002` on h1 until the traffic thins
   out. Which window does srv advertise at the end? What does h1 keep
   sending, how large is it, and how do the intervals develop? Find the
   timer in `ss -tino dst 10.6.40.2` on h1, and the full buffer in
   `ss -tnm` on srv (the `Recv-Q` column). How many bytes did srv accept,
   and how many is bash still holding? Then `kill %1`.

Then run `netlab check`.

## Review questions

<details><summary>With 10% loss towards srv, the upload slowed down several times over, but the download hardly at all. Why?</summary>

In the upload the lost packets are data: each loss must be detected and
repaired, and each one makes the sender cut its congestion window. In the
download the packets crossing the lossy direction are ACKs. ACKs are
cumulative, so the next one that gets through acknowledges everything the
lost ones would have. The sender sees slightly burstier acknowledgements
and nothing it interprets as congestion.
</details>

<details><summary>Why three duplicate ACKs before retransmitting, and why does the tail of a transfer benefit least from this?</summary>

Packets can be reordered without being lost; a segment overtaken by one or
two others produces one or two duplicate ACKs and then arrives.
Retransmitting on the first duplicate would waste bandwidth on every
reordering. Three is the classic compromise. Duplicate ACKs are caused by
segments that arrive *after* the hole, so if the last segments of a burst
are lost there is nothing behind them to trigger any, and the sender must
fall back to a timer. Linux's tail loss probe exists for exactly that case.
</details>

<details><summary>A sensor uploads over a link with 300 ms round-trip time. Its firmware sets SO_RCVBUF to 4 kB on the server side. What limits the throughput?</summary>

The receive window. The sender may have at most one window's worth of data
in flight per round trip, so the ceiling is about 4000 bytes per 300 ms:
13 kB/s, whatever the link's capacity and however large the congestion
window grows. Throughput cannot exceed window divided by round-trip time.
Without window scaling the same formula caps any connection at 64 kB per
round trip.
</details>

<details><summary>An application writes to a socket and write() blocks for an hour. The peer's machine is up. What is happening on the wire, and how would you prove it?</summary>

The peer's application has stopped reading: its receive buffer filled, it
advertised a zero window, the local send buffer filled as well, and
`write()` now waits for space. On the wire there is only a window probe
every so often, answered by an ACK with `win 0`. `ss -tino` shows
`timer:(persist,...)` on the sender, and `ss -tn` on the peer shows a large
`Recv-Q`. The connection is healthy as far as TCP is concerned and will
stay like this indefinitely, since the peer answers every probe.
</details>

<details><summary>You add `netem delay 100ms` to a router's LAN interface and the ping time from a LAN host to the internet rises by 100 ms, not 200. Why?</summary>

A qdisc acts on what its interface transmits. The router's LAN interface
transmits only the packets going towards the LAN, so only replies are
delayed; requests arrive on that interface and are not touched. To delay
both directions, shape the egress of both interfaces.
</details>

## Going deeper

- RFC 6298 (computing the retransmission timer), RFC 5681 (congestion
  control and fast retransmit), RFC 2018 and RFC 6675 (SACK and SACK-based
  recovery), RFC 8985 (RACK-TLP), RFC 9438 (CUBIC), RFC 9293 section 3.8.6
  (window management, zero-window probing)
- `man 8 tc-netem` (delay distributions, correlated loss, reordering,
  corruption, rate), `man 8 ss`, `man 7 tcp` (`TCP_INFO`,
  `TCP_USER_TIMEOUT`)
- `net/ipv4/tcp_input.c` (`tcp_ack`, `tcp_fastretrans_alert`),
  `net/ipv4/tcp_timer.c`, `net/ipv4/tcp_recovery.c` (RACK),
  `net/ipv4/tcp_cubic.c`, `net/sched/sch_netem.c`
- `nstat -az 'TcpExt*'` and `Documentation/networking/snmp_counter.rst`
  for what each counter means
