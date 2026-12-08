# 14.4 NTP: what time is it, and how sure are you

## Why this matters

A good deal of security rests on machines agreeing what time it is. A
certificate is valid between two dates. A Kerberos ticket, a one-time
password, a signed DNS record and a signed update manifest are each
accepted only inside a window. Logs from two machines can be put in
order only if their clocks agree. A machine that can be told the wrong
time can be made to accept what has expired and to reject what is
valid.

Small devices have it worst. Many have no battery-backed clock and
start at 1970, or at the date their firmware was built. They cannot
check a certificate until they know the time, so they ask the network
first, over a protocol that in its common form has no authentication.

The protocol itself is one of the neater pieces of engineering in the
stack: two machines with different clocks, joined by a path of unknown
delay, work out both the difference and the delay from four numbers.
You implement that calculation here, find its one blind spot by
measurement, and reject the answers a client must not act on.

## Concepts

**SNTP** is the client's half of NTP reduced to a single exchange: one
48-byte datagram to UDP port 123 and one back. The packet is the same
as in full NTP, which adds many servers, filtering of samples over
time, and a control loop that steers the clock.

```
 byte 0      LI (2 bits) . version (3 bits) . mode (3 bits)
 byte 1      stratum
 byte 2      poll        log2 of the polling interval in seconds
 byte 3      precision   log2 of the clock's resolution in seconds, signed
 4 bytes     root delay        \  round trip and error bound from this server
 4 bytes     root dispersion   /  to its reference clock, 16.16 fixed point
 4 bytes     reference ID
 8 bytes     reference timestamp   when this server's clock was last set
 8 bytes     origin timestamp      the client's transmit timestamp, copied
 8 bytes     receive timestamp     when the request arrived at the server
 8 bytes     transmit timestamp    when this packet left its sender
```

- **Mode**: 3 is a client's request, 4 a server's answer. (1 and 2
  are for peers, 5 is broadcast, 6 and 7 are management queries.)
- **Version** is 4; 3 is still common and servers answer both. A
  version 4 request begins with 0x23, a version 3 request with 0x1b.
- **Leap indicator**: 0 normally, 1 or 2 to announce a leap second,
  3 for "my clock is not synchronised".
- **Stratum**: 1 is a server with a reference clock attached (a GPS
  receiver, a radio clock). A server synchronised to a stratum n
  server is stratum n + 1. It counts distance, not quality. 0 is not a
  stratum: see below.
- **Reference ID**: for stratum 1, four ASCII characters naming the
  clock (`GPS`, `PPS`, `DCF`). For higher strata, the IPv4 address of
  the server this one is synchronised to. It exists so that two
  servers can notice that they are following each other.

**A timestamp** is 64 bits: 32 bits of seconds since 1 January 1900,
00:00 UTC, and 32 bits of binary fraction, so the unit is 2^-32 s,
about 233 picoseconds. 1900 to 1970 is 2 208 988 800 seconds; add that
to Unix time. The seconds field wraps on 7 February 2036. Treated as
unsigned numbers and subtracted modulo 2^64, two timestamps less than
68 years apart still give the right difference, which is how
implementations get across the wrap.

**Four timestamps.**

```
          t1                                   t4        the client's clock
 client ---+-----------------------------------+----->
            \                                 /
             \  request                      /  answer
              \                             /
 server -------+---------------------------+--------->
              t2                          t3             the server's clock
```

The client notes t1 when it sends and t4 when the answer arrives. The
server writes t2 and t3 into the answer. Let the server's clock be
ahead of the client's by θ, and let the trips take a and b:

```
 t2 = t1 + θ + a            t4 = t3 - θ + b

 offset = ((t2 - t1) + (t3 - t4)) / 2  =  θ + (a - b) / 2
 delay  =  (t4 - t1) - (t3 - t2)       =  a + b
```

- The delay does not contain the time the server took to answer. That
  is why the server sends two timestamps and not one.
- The offset is exact if a = b. Otherwise it is wrong by half the
  difference, and nothing in the four numbers says so: a path that is
  slow on the way out looks exactly like a server whose clock is
  ahead. Since a and b lie between 0 and the delay, the true offset is
  within **delay / 2** of the computed one. That is the only guarantee
  a single exchange gives, and it is the reason NTP prefers the sample
  with the smallest delay when it has several.

**What ties an answer to a request** is the origin timestamp. The
server copies the request's transmit timestamp there. The client
compares all 64 bits with what it sent and ignores a packet that does
not match: an answer to an earlier request, a duplicate, or something
made up by a machine that did not see the request. To such a machine
the low bits of the client's clock at the moment of sending are a
number it has to guess.

**Answers that match and are still no time.**

- *Leap indicator 3*, or a transmit timestamp of zero: the server has
  no time to give. A server that has just started says this until it
  has synchronised.
- *Stratum 0* is a **kiss-o'-death**. The reference ID holds a
  four-character code: `RATE` (you are asking too often), `DENY` and
  `RSTR` (you are not allowed; stop). The timestamps in it mean
  nothing.

**What it does not protect against.** Someone on the path can read t1
and forge anything. Someone who can only delay packets, in one
direction, shifts the client's result by up to half the delay added,
and no authentication prevents that. Network Time Security (NTS, RFC
8915) authenticates the server and the packets; plain NTP, which is
what nearly all devices speak, does neither.

## In the kernel and in C

- **Reading the clock.** `clock_gettime(CLOCK_REALTIME, &ts)` gives
  seconds since 1970 and nanoseconds. The NTP fraction is
  `ns * 2^32 / 10^9`, computed in 64 bits with the multiplication
  first: `((uint64_t)ts.tv_nsec << 32) / 1000000000`. The product is
  below 2^62, so it fits. `CLOCK_REALTIME` is the clock that is set
  and steered, so it can jump; intervals, like this program's timeout,
  are measured with `CLOCK_MONOTONIC`.
- **`clock_gettime()` is usually not a system call.** The kernel maps
  a small shared object, the vDSO, into every process, and its
  `__vdso_clock_gettime()` reads the time from a page the kernel keeps
  up to date. `strace` does not show the calls, and in a statically
  linked binary there is no `syscall` instruction for them: the
  startup code finds the vDSO through the `AT_SYSINFO_EHDR` entry of
  the auxiliary vector and looks the symbol up.
- **Where the timestamps are taken.** t1 is read just before `send()`
  and t4 just after `recv()` returns. Whatever happens between the
  frame's arrival and the process running again (interrupt, softirq,
  scheduler) is counted as network delay on the way back, and so
  enters the offset at half its size. Daemons that care ask the kernel
  for its own receive time with `SO_TIMESTAMPNS` or `SO_TIMESTAMPING`,
  which arrives as a control message with `recvmsg()`, and on suitable
  hardware is taken by the network card.
- **The arithmetic.** Keep each timestamp as one `uint64_t`. Subtract
  two of them as unsigned numbers and cast the result to `int64_t`:
  that is the signed difference in units of 2^-32 s, also across the
  wrap. Convert the *differences* to `double` and divide by 2^32.
  Without the cast, a negative difference, such as t2 - t1 when the
  server's clock is behind, becomes a number near 2^64 and the offset
  comes out around four billion seconds. Converting whole timestamps
  to `double` first is a smaller error: 53 bits of mantissa leave 21
  bits for the fraction, about half a microsecond. That is harmless
  here, and not in a daemon that disciplines a clock to microseconds.
- **The socket** is connected, as in lab 14.2: datagrams from any
  other address or port do not reach it, and a closed port answers
  with an error instead of a timeout. An unbound socket gets a random
  source port, which is what a client wants. Programs that bind port
  123 for their queries, as old `ntpdate` did, make the port one thing
  less to guess.
- **Setting the clock** is not part of this lab, and could not be:
  there is one `CLOCK_REALTIME` per kernel. Network namespaces do not
  separate it, and time namespaces cover only `CLOCK_MONOTONIC` and
  `CLOCK_BOOTTIME`. That is why the lab's servers keep their clock as
  an offset in user space. A real client needs `CAP_SYS_TIME` and has
  two ways. `clock_settime()` steps the clock, which is right for a
  large error at boot. `adjtimex()` hands the offset to the kernel,
  which removes it gradually by running the clock up to 500 parts per
  million fast or slow, so that time never goes backwards for the
  programs running; half a second takes about seventeen minutes.
- **In a disassembler** an SNTP client is small and full of constants:
  2208988800 as `0x83AA7E80`; a 48-byte buffer whose first byte is set
  to 0x23 or 0x1b, often the only byte set; port 123 as the bytes
  `00 7b`; and the conversion, either the integer form above (a shift
  by 32 and a division by 1000000000, which the compiler turns into a
  multiplication and a shift) or floating point with the constant
  4294967296.0, or 4294.967296 where the source has microseconds.
  What to look for: is the answer's origin timestamp (offset 24)
  compared with the eight bytes that were sent at offset 40? Is the
  length checked before fields at offsets 32 to 47 are read? Are mode,
  stratum and leap indicator tested? And what is done with the result:
  a call to `settimeofday()` or `clock_settime()` with a value taken
  straight from offset 40 of the packet is a client that anyone on the
  path can set to any date, and one without the origin check can be
  set by anyone at all.

## Lab

```
  h1 10.14.40.10 --- eth0 r1 eth1 --- ntp 10.14.41.2, and eight more addresses
                          eth2 ------ far 10.14.42.2
```

r1 holds back every packet it sends (`netem`): 50 ms towards h1, 50 ms
towards ntp, 90 ms towards far. Both servers have the same clock, and
it is not your machine's: finding the difference is the task. Each
further address of ntp belongs to a server that gets one thing wrong;
`netlab status` lists them.

Your program is `sntp SERVER`. `main()` and `exchange()`, which sends
the request and waits two seconds for an answer, are given; the comment
at the top of the file shows the output and the exit statuses. You
write four functions.

1. **`ntp_now()` and `build_request()`.** Run `./bin/sntp 10.14.41.2`
   in h1 with `tcpdump -lni eth0 -X udp port 123` beside it. The server
   answers a correct request whether or not your program can read the
   answer yet. In the answer, find the first byte, the stratum, the
   reference ID and the four timestamps. Is the origin timestamp what
   you sent? From the seconds of the receive timestamp and of your
   transmit timestamp, estimate the offset by hand.
2. **`check_reply()` and `compute()`.** Run it again. How does the
   offset compare with your estimate? Compare the delay with what
   `ping 10.14.41.2` reports. The server waits 150 ms before it
   answers: find that interval in the answer's timestamps, and check
   that it is not in your delay.
3. **How good is one sample?** Run it five times. How much do the
   offsets differ? What bound does the theory give for the error of
   each?
4. **The far server.** `./bin/sntp 10.14.42.2`. It has the same
   clock. Before you run it, work out the delay and the offset you
   expect from the three netem values. Then measure. Can `ping` tell
   you that the path is asymmetric?
5. **Change the path.** Make it symmetric and measure again:

   ```
   netlab sh r1 tc qdisc change dev eth2 root netem delay 50ms
   ```

   Then make it asymmetric the other way, with `delay 10ms`. Predict
   the sign and the size of the error first. Put it back before you
   run the check, which expects 90 ms:

   ```
   netlab sh r1 tc qdisc change dev eth2 root netem delay 90ms
   ```
6. **Servers that get it wrong.** Query each address from `netlab
   status` with a capture running, and say which test in your
   `check_reply()` rejects the answer. One answer arrives at h1 and
   never reaches your program: which, and what dealt with it? (Look
   for an ICMP message leaving h1.)
7. **Break the arithmetic.** Remove the casts to `int64_t` in
   `compute()` and query the server. Explain the number. Put them
   back.

Then run `netlab check`.

## Review questions

<details><summary>Both servers have the same clock, and sntp reports offsets 20 ms apart. Which is right, and what could the client have known?</summary>

The near one, because its path is symmetric: 50 ms each way. The far
server's request takes 90 ms and its answer 50 ms, so the computed
offset is the true one plus (90 - 50) / 2 = 20 ms. The client cannot
see this. It knows a + b = 140 ms and nothing about a and b
separately; a server whose clock really was 20 ms further ahead, on a
symmetric path of 70 ms each way, would produce the same four
timestamps. What the client can say is that the true offset lies
within 70 ms of its result, and within 50 ms of the near server's. The
two intervals overlap, so the measurements do not contradict each
other, and the one with the smaller delay is the better one. This is
what NTP's clock filter does with the last eight samples.
</details>

<details><summary>What does a client that leaves out the origin check accept, and from whom?</summary>

Any 48-byte datagram with mode 4 that reaches its socket. With a
connected socket that means: from the server's address and port, to
the client's source port. The addresses are forgeable and known, so
what is left is the source port, at most 16 bits, and none if the
client always sends from port 123. Whoever gets such a packet in
before the real answer chooses the client's time. With the check, the
forger also needs the 64 bits of the transmit timestamp, of which the
fraction, at least, cannot be predicted from outside. An attacker on
the path sees them and is not hindered at all. The same check is what
makes a kiss-o'-death safe to obey: without it, a forged `DENY` turns
off a client's time source with one packet.
</details>

<details><summary>The server took 150 ms to answer and the delay came out as 100 ms. Where did the 150 ms go, and what would a protocol with a single server timestamp measure?</summary>

It is t3 - t2, which the delay formula subtracts: t4 - t1 is 250 ms by
the client's clock, t3 - t2 is 150 ms by the server's, and the
difference is time on the network. Both intervals are measured on one
clock each, so the offset between the clocks cancels. With only one
server timestamp the client would have to assume the server answered
instantly; the 150 ms would count as path delay, all on the way back
as far as the offset is concerned, and the result would be wrong by
75 ms. Protocols that return just "the time" (the Date header of an
HTTP response, the old time protocol on port 37) have this error and
the whole round trip as uncertainty.
</details>

<details><summary>Why subtract the timestamps as unsigned 64-bit numbers and only then convert, and what goes wrong with each of the two obvious alternatives?</summary>

The unsigned difference, read as a signed number, is the true
difference whenever the timestamps are less than 2^63 units, 68
years, apart. That holds for any two clocks worth comparing, and it
holds when one timestamp is just before the wrap of 2036 and the
other just after. Alternative one, subtracting without the signed
cast: a difference that should be negative becomes about 2^64, and
after the division the offset is around 4.29 billion seconds, 136
years. Alternative two, converting each timestamp to `double` and
subtracting those: a double keeps 53 bits, so about 11 of the 32
fraction bits are lost and the result is good to half a microsecond.
It also gets the wrap wrong: a timestamp of 2036 converts to a small
number, one of 2035 to a large one, and their difference is 136 years
instead of a few seconds.
</details>

<details><summary>A camera has no battery-backed clock. After power-up it fetches the time by SNTP and then opens a TLS connection to its vendor. What can an attacker on its network path do?</summary>

Set its clock. Plain SNTP is unauthenticated, and on the path the
origin check is no obstacle. With the clock moved back, a certificate
that has expired, perhaps one whose private key leaked or was
retired, is valid again, and so is an old signed firmware manifest
that names a version with known bugs. Moved forward, the vendor's real
certificate is "expired", the connection fails, and the device may
fall back to something weaker. The device cannot use TLS to protect
the time request because TLS needs the time. Ways out exist and each
costs something: NTS, a lower bound compiled into the firmware (never
accept a time before the build date), remembering the last known time
in flash, or taking the time from several servers and refusing large
steps.
</details>

## Going deeper

- RFC 5905: section 6 for the timestamp formats, section 7.3 for the
  packet, 7.4 for the kiss codes, section 8 for the on-wire protocol
  and the origin check, section 10 for the clock filter. RFC 4330
  describes SNTP as a client would implement it
- `man 2 clock_gettime`, `man 2 adjtimex`, `man 7 vdso`, `man 7
  time_namespaces`; `SO_TIMESTAMPNS` in `man 7 socket` and
  `Documentation/networking/timestamping.rst`
- busybox `networking/ntpd.c`: a complete client and server in one
  file, and what most small devices run. Find its equivalents of your
  four functions
- Malhotra, Cohen, Brakke and Goldberg, "Attacking the Network Time
  Protocol" (2015): forged kiss-o'-death packets, and what follows
  from moving a clock
- NTP as an amplifier: one mode 7 `monlist` request answered with up
  to a hundred packets, the basis of the reflection attacks of 2014,
  and the reason servers restrict modes 6 and 7
- RFC 8915 (Network Time Security), and PTP (IEEE 1588), which gets
  below a microsecond by timestamping in hardware and measuring the
  path in each direction
