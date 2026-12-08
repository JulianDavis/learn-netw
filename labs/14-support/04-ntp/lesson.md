# 14.4 NTP: what time is it, and how sure are you

## Why this matters

Clocks drift. A machine left alone loses or gains seconds a day, and a
surprising amount breaks when two machines disagree about the time:
certificates look expired or not-yet-valid, Kerberos tickets fail, logs
from different hosts cannot be lined up, and `make` rebuilds the wrong
things. NTP is how machines agree, to within milliseconds, over a network
whose own delay is the very thing in the way. The clever part is that it
measures the clock difference *and* the network delay from four timestamps,
and is right even when it has no idea how far away the server is — as long
as the path is symmetric.

The reason to write a client rather than read about one is that the
arithmetic is subtle (two subtractions you must do in the right order and
the right width), the validation matters (an answer you must not believe
looks almost exactly like one you must), and the failure mode is quiet: a
client that trusts a bad answer sets the clock wrong and everything above
it fails in confusing ways. You will build an SNTP client that asks a
server the time, works out the offset and the round-trip delay, and refuses
the several kinds of answer that are not trustworthy.

## Concepts

### The 48-byte packet

Plain NTP (and SNTP, its simple-client subset) is one 48-byte UDP datagram
each way, port 123:

```
 LI VN Mode  1   leap indicator (2 bits) | version (3) | mode (3)
 stratum     1   1 = has a reference clock; 2..15 = steps from one; 0 = kiss-o'-death
 poll        1   log2 of the poll interval
 precision   1   log2 of the clock precision (signed)
 root delay  4   delay to the reference clock (16.16 fixed)
 root disp   4   dispersion (error bound)
 refid       4   4 chars for stratum 1 (the reference clock); an IPv4 address otherwise
 reference  8   when the server's clock was last set
 origin     8   t1: the client's transmit timestamp, copied back
 receive    8   t2: when the request reached the server
 transmit   8   t3: when the answer left the server
```

**Mode** is 3 in a client request and 4 in a server reply. **Stratum** says
how far the server is from a real clock: 1 is directly attached to one (GPS,
a radio clock, listed in `refid` as four characters like `GPS`), 2 is
synchronised to a stratum-1 server, and so on; 0 is reserved for the
kiss-o'-death described below. The three timestamps the server fills in,
plus the one the client notes when the answer arrives, are the whole game.

### A timestamp, and the epoch

An NTP timestamp is **64 bits**: the top 32 are seconds since
**1900-01-01**, the bottom 32 a binary fraction of a second (so one unit is
2^-32 s, about 233 ps). Note the two gotchas. The epoch is 1900, not 1970:
to convert from Unix time you add **2208988800** seconds. And the 32-bit
seconds field **wraps in 2036**; NTP handles this with eras, but a naive
client that treats the field as an absolute Unix-ish time breaks then.

### Offset and delay from four timestamps

Four moments bound one exchange:

```
 t1  client sends the request      (by the client's clock)
 t2  server receives it            (by the server's clock)
 t3  server sends the answer       (by the server's clock)
 t4  client receives the answer    (by the client's clock)
```

t1 and t4 the client measures; t2 and t3 the server reports. Then:

```
 offset = ((t2 - t1) + (t3 - t4)) / 2
 delay  = (t4 - t1) - (t3 - t2)
```

The delay is the total round trip (`t4 - t1`) minus the time the server
spent holding the request (`t3 - t2`): what is left is time on the wire, and
the server's own processing does *not* count. The offset is how far the
server's clock is ahead of the client's. The averaging in the offset cancels
the network delay **only if the path is symmetric** — the same time each
way. When it is not, the offset is wrong by half the asymmetry, and NTP
cannot detect this from one exchange: the lab's distant server is reached
over a path that is slower in one direction, and you will measure its offset
wrong by exactly half the difference, though its clock is identical to the
near server's. That blind spot is fundamental, not a bug.

### Answers you must not believe

The one thing that ties a reply to your request is the **origin timestamp**:
the server copies your t1 (your transmit timestamp) into it. An answer whose
origin field is not the t1 you sent is not an answer to your request — it is
late, duplicated, or forged — and must be dropped. On top of that: the mode
must be 4 (server), not 3 (your own request bounced back) or anything else;
a **leap indicator of 3** or a zero transmit timestamp means the server's
own clock is unsynchronised and has nothing to give; and a **stratum of 0**
is a *kiss-o'-death*, a control message (the `refid` holds a four-letter
code like `RATE` or `DENY`) telling the client to back off, not a time. The
lab sends all of these and a correct client rejects every one.

## In the kernel and in C

Reading the clock is `clock_gettime(CLOCK_REALTIME, &ts)`, which gives
seconds and nanoseconds since the Unix epoch. Converting to an NTP
timestamp: add 2208988800 to the seconds for the high half, and scale the
nanoseconds by 2^32 / 10^9 for the low half — do the multiply first and in
64 bits (`((uint64_t)ns << 32) / 1000000000`), or you lose all the
precision. Take t1 as late as you can before `send()` and t4 as early as you
can after `recv()`, so the timestamps bracket the network time and not your
own code.

The offset and delay computation has one trap that the lab's checks will
catch. The timestamps are 64-bit, and a `double` has only 53 bits of
mantissa: convert a raw timestamp to `double` and you lose the low bits.
The differences, though, are small. So subtract first, on the `uint64_t`
values, cast each difference to `int64_t` (a difference can be negative),
and *only then* convert to `double` and divide by 2^32. Unsigned subtraction
also comes out right across the 2036 wrap, which converting-then-subtracting
would not.

A note on scope: this client only *reads* the clock and prints the offset.
Setting the clock is a privileged operation (`clock_settime`, or better
`adjtimex(2)` to slew rather than step it) and, in Linux, the clock is a
property of the kernel, not of a network namespace — every namespace in the
lab shares one `CLOCK_REALTIME`. So the server in this lab keeps a clock
*offset* of its own in user space and applies it to every timestamp, rather
than actually changing the system time; that is why the offset you measure
is a fixed, known number rather than nearly zero.

In a disassembler an NTP client is recognisable from the constant
`2208988800` (`0x83AA7E80`), the 48-byte packet with its first byte
`0x23` (LI 0, version 4, mode 3) in a request and `0x24` in a reply, and
the port `123`.

## Lab

`netlab up 14.4`. `h1` reaches two time servers through a router that holds
every packet back by a fixed amount (`netem`), so the servers are a
realistic distance away: a near one (stratum 2) and a far one (stratum 1)
whose path is deliberately asymmetric. The near server has several
addresses, each running a server that gets one thing wrong.

Write `sntp.c` — four `TODO`s; `exchange()`, which sends the request and
waits for the answer, is given. Run it:

```
netlab sh h1 ./labs/14-support/04-ntp/bin/sntp 10.14.41.2
```

It prints the stratum, the reference ID, the offset and the delay. Compare
the near and far servers: same clock, but the far one's offset is wrong by
half its path asymmetry, and its delay is larger. Then point it at the
misbehaving addresses (`netlab show 14.4` lists them) and confirm your
client refuses each. Watch a request and reply with
`netlab sh h1 tcpdump -i eth0 -n port 123`.

`netlab check 14.4` checks the request you build, the offset and delay you
compute against both servers, and that you reject every bad answer.

## Review questions

<details><summary>The near and far servers keep the same clock, yet sntp reports different offsets. Which number differs, by how much, and why can NTP not correct it?</summary>

The far server is reached over a path that is slower in one direction than
the other (the lab's router delays its link more going out than coming
back). The offset formula averages the out and back trips assuming they are
equal; when they are not, the measured offset is off by half the
difference. The delay comes out larger too (it is the full round trip). NTP
cannot correct this from a single exchange because nothing in the four
timestamps reveals the asymmetry — the client sees only totals. Real NTP
mitigates it by combining many servers and samples and discarding outliers,
but a one-sided path remains a systematic error.
</details>

<details><summary>Why is the origin timestamp check the one that matters most, and what attack does omitting it enable?</summary>

The origin timestamp is the server echoing the exact t1 you put in your
request — a value an off-path attacker, who never saw your request, cannot
know. It is what distinguishes a genuine answer from a forged or replayed
one. Omit the check and your client will accept any mode-4 packet to port
123 with a plausible stratum, so an attacker who can send you packets can
set your clock to anything — pushing it forward past a certificate's expiry,
or back to replay something. (This is also why source-port randomisation and
NTP's more recent authentication matter.) The lab's "wrong-origin" server
tests exactly this.
</details>

<details><summary>Why convert the four timestamps to double only after subtracting, and not before?</summary>

A `double` has a 53-bit mantissa; an NTP timestamp has 64 significant bits
(seconds since 1900 in the high 32, fraction in the low 32). Converting a
whole timestamp to `double` silently drops its low bits — the
sub-millisecond part you are trying to measure. The *differences* (t2-t1
etc.) are small numbers that fit in a double with room to spare, so you
subtract on the 64-bit integers first, cast to signed (differences go
negative), and convert the small result. Doing it the other way loses
precision and, across the 2036 seconds-field wrap, gives nonsense.
</details>

## Going deeper

- RFC 5905 (NTPv4) — read sections 7 and 8 for the packet and the
  on-wire protocol — and RFC 4330 (SNTP) for the client subset you built
- `ntpd`, `chrony` (`chronyc tracking`, `chronyc sources`) and
  `systemd-timesyncd` as real clients; `sntp -d <server>` from the ntp
  distribution shows the four timestamps
- `adjtimex(2)` and `clock_adjtime(2)`: how the clock is *slewed* (sped up
  or slowed) rather than stepped, so time never goes backwards, and the
  kernel's NTP discipline (`kernel/time/ntp.c`)
- NTS (RFC 8915), Network Time Security, which finally authenticates NTP;
  and the older symmetric-key and autokey schemes and why they failed
- NTP reflection/amplification (the `monlist` command, CVE-2013-5211) as
  the UDP-amplification pattern again, and why `restrict` and disabling
  `monlist` matter on a public server
- PTP (IEEE 1588) for sub-microsecond time with hardware timestamping,
  and `SO_TIMESTAMPING` for reading NIC timestamps on Linux
