# 14.2 DNS: from a query to an iterative resolver

## Why this matters

Nearly every connection begins with a name being turned into an
address, and whoever controls that answer controls where the
connection goes. The answer arrives in a UDP datagram that carries no
proof of where it came from. What a client can do is check that a
response matches the query it sent, and what a resolver can do is
make that match hard to guess. Both are a few lines of code that are
easy to leave out, and for years widely used resolvers did.

In lab 7.5 you wrote the hard part of a DNS parser: names, compression
pointers, records. Here that parser is given, and you write what sits
on top of it: the exchange with one server, over UDP and over TCP, and
then the walk from the root of the tree to the server that knows the
answer. That walk is what "resolving" means. Having done it by hand
makes the output of `dig +trace`, the contents of a resolver's cache
and the classic attacks on both readable.

For firmware it matters in a simple way. Small devices carry their own
DNS client, often written for the product, and it receives data from
the network before anything else on the device does.

## Concepts

**The message**, as in lab 7.5: a 12-byte header, then the question,
then three lists of records.

```
 ID       16 bits   chosen by whoever asks, copied into the response
 flags    16 bits   QR . opcode(4) . AA TC RD RA . Z(3) . RCODE(4)
 QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT   16 bits each
 question:  QNAME  QTYPE(16)  QCLASS(16)
 records:   NAME  TYPE(16)  CLASS(16)  TTL(32)  RDLENGTH(16)  RDATA
```

| Bit | Mask | Meaning |
|---|---|---|
| QR | 0x8000 | 0 in a query, 1 in a response |
| AA | 0x0400 | the server is authoritative for the name: this is not from a cache |
| TC | 0x0200 | truncated: the response did not fit, ask again over TCP |
| RD | 0x0100 | recursion desired: "do the whole lookup for me". Copied into the response |
| RA | 0x0080 | recursion available: this server does that |

RCODE, the low four bits: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN (the name
does not exist), 5 REFUSED. The three record lists are *answer*,
*authority* and *additional*. Record types here: A 1, NS 2, CNAME 5,
SOA 6, TXT 16.

**Three kinds of program speak this protocol.**

- An *authoritative server* holds the data of one or more **zones**
  and answers only from them, with AA set. It never asks anyone else.
- A *recursive resolver* holds no data of its own. Given a question
  with RD set, it finds the answer by asking authoritative servers,
  keeps it in a cache for the record's TTL, and returns it with RA
  set.
- A *stub resolver* is the client in the C library behind
  `getaddrinfo()`. It sends one query with RD set to the resolver
  named in `/etc/resolv.conf` and takes what comes back.

`dnsq SERVER NAME` is a stub. `dnsq -i ROOT NAME` does what a
recursive resolver does, without the cache.

**Zones and delegation.** The name space is a tree, read from the
right: the root, `lab`, `corp.lab`, `www.corp.lab`. A zone is a part
of the tree that one set of servers is authoritative for. Where a zone
hands a subtree to other servers there is a *delegation*: NS records
that name the child zone's servers. The root zone delegates `lab`; the
`lab` zone delegates `corp.lab`. Zone boundaries need not fall at
every dot.

**What a server can say** to a question about a name:

| Response | Recognised by | Meaning |
|---|---|---|
| answer | records for the name in the answer section | here it is |
| alias | a CNAME record for the name in the answer section | the name is another name; look that one up |
| referral | no answer, NS records in the authority section, AA clear | not mine; these servers are closer |
| no data | NOERROR, no answer, a SOA record in authority, AA set | the name exists, a record of that type does not |
| no name | NXDOMAIN, AA set | the name does not exist |
| refusal | REFUSED | I have nothing to do with that name |

A referral usually carries the addresses of the servers it names, as A
records in the additional section. That is **glue**, and for a server
whose name lies inside the zone being delegated it is indispensable:
`corp.lab` is served by `ns1.corp.lab`, whose address could otherwise
only be learned by asking `ns1.corp.lab`. When the server's name lies
elsewhere (`shop.lab` served by `ns.host.net`), the parent has no
business knowing its address and sends none.

**Iteration** is the loop a resolver runs:

```
 server = a root server
 repeat:
     ask server for the full name, RD clear
     answer            -> done
     alias             -> name = target, server = root, again
     referral + glue   -> server = that address, again
     referral, no glue -> resolve the name-server's name first (the same
                          loop, from the root), then server = its address
     anything else     -> done: no such name, no such record, or failure
```

Every server is asked the whole question. There is no step in which
the resolver asks "who is `lab`?"; it asks the root for
`www.corp.lab` and the root replies with what it knows that is
closest, the delegation of `lab`.

Nothing in the protocol makes this loop end. A CNAME can point at a
name whose CNAME points back. A server can refer you to itself, or to
a server whose name can only be resolved by asking that server. A
resolver therefore counts: queries per lookup, aliases followed,
nested lookups.

**512 bytes, and TCP.** A DNS message over UDP is at most 512 bytes
unless the client has said that it accepts more (EDNS, an OPT record
in the additional section, which `dnsq` does not send). A response
that would be larger is sent with TC set and the records left out. The
client then asks the same question over TCP on port 53, where each
message is preceded by its length as a 16-bit big-endian number.
TCP is a byte stream: that length prefix is the only message boundary
there is.

**What makes a response believable.** A client accepts a datagram as
the response to its query if it comes from the address and port the
query went to, arrives at the port the query came from, has QR set,
and carries the query's ID and the query's question. Someone on the
path sees all of those and can forge a perfect response; only DNSSEC,
which signs the records, helps against that. Someone *off* the path
sees none of them and has to guess the ID and the client's source
port, nominally 32 bits. With a fixed source port it is 16, which is a
few seconds of traffic. That was the state of most resolvers until
2008.

Losing one race does not stop such an attacker. Kaminsky's observation
was that the attacker can make the resolver ask as often as it likes,
for names that do not exist and so are never in the cache
(`a1.bank.lab`, `a2.bank.lab`, ...), and put the record that matters
into the authority and additional sections of each forged response.
Hence two rules for a resolver. Use an unpredictable ID *and* an
unpredictable source port for every query. And believe a response
only about names inside the zone of the server that was asked (the
*bailiwick* rule): glue for `ns1.corp.lab` from the servers of `lab`
is plausible, an address for `www.bank.lab` from the servers of
`shop.lab` is not.

## In the kernel and in C

- **A new socket per query.** An unbound UDP socket is given a port by
  the kernel when it first needs one (`connect()` or the first send),
  chosen at random from `net.ipv4.ip_local_port_range`, 32768 to 60999
  unless changed. That is the source port randomisation, for free,
  about 28000 values. A client that calls `bind()` with a fixed port,
  or keeps one socket for all its queries, gives it up.
- **`connect()` on a UDP socket** sends nothing. It stores the peer's
  address and port in the socket. From then on the socket receives
  only datagrams from exactly that address and port (the socket lookup
  on input compares them), `send()` needs no destination, and an ICMP
  error caused by a datagram the socket sent is reported by the next
  call: a query to a port where nothing listens fails at `recv()`
  with `ECONNREFUSED` instead of running into the timeout. A client
  that uses `sendto()` and `recvfrom()` on an unconnected socket has
  to compare the sender's address and port itself, and many did not.
- **The ID** comes from `getrandom()`. A counter, the time or `rand()`
  can be predicted by someone who has seen one earlier query.
- **`is_answer()`** has to compare the question, not just the ID. The
  question is copied by the server from the query, so the response's
  bytes from offset 12 must equal the query's, and a plain `memcmp()`
  does it, after a check that the response is at least as long. The
  QR bit matters too: a datagram that is the client's own query sent
  back passes every other test, and parses as a response with no
  records.
- **Timeouts** on the UDP side are `poll()` with what is left of a
  deadline, in a loop, because a datagram that is not the answer must
  not restart the clock. On the TCP side `SO_RCVTIMEO` and
  `SO_SNDTIMEO` make a blocked `recv()` or `send()` fail with `EAGAIN`.
- **Reading from a stream.** `recv()` on a TCP socket returns between
  one byte and the number asked for, however the sender wrote them.
  Reading a message is two loops: until two bytes are in, then until
  that many bytes are in. `recv()` with `MSG_WAITALL` is the same loop
  inside the kernel. A return of 0 means that the peer closed the
  connection, which in the middle of a message is an error. The length
  comes from the network and has to be compared with the size of the
  buffer before it is used.
- **Writing to a stream.** The prefix and the message go out in one
  `send()`. Two calls make two segments, and with Nagle's algorithm
  the second small one waits for the first to be acknowledged. RFC
  7766 asks for a single write for this reason.
- **`resolve()` calls itself** for a name server without glue. A
  `struct msg` with 64 decoded records is about 50 kB, so each level
  allocates its own with `malloc()` instead of using the stack. The
  recursion depth is bounded by a counter, and the total number of
  queries by a global one.
- **The stub in libc.** `getaddrinfo()` in glibc ends in `res_send()`
  (`resolv/res_send.c`), which reads the servers from
  `/etc/resolv.conf`, sends over UDP with a random ID from a socket
  per server, compares ID, source address and question, and repeats
  over TCP when TC is set. musl has its own, much smaller
  implementation in `src/network/res_msend.c`, which is what
  OpenWrt-based firmware uses.
- **In a disassembler** a DNS client shows `socket(2, 2, 0)` and a
  `sockaddr_in` with the port bytes `00 35`; a comparison of two bytes
  of the response with two stored bytes (the ID), or its absence; tests
  of byte 2 with 0x80 (QR) and 0x02 (TC), and of byte 3 with 0x0f
  (RCODE); in the name decoder the mask 0xc0 and a combination
  `(b & 0x3f) << 8 | next`. What to check there: is the jump target
  compared with the message length, and is the number of jumps
  counted? Is the output buffer's size tested for each label? After
  that: does the code compare the question, and where does the source
  port come from (a `bind()` with a constant, or none)? In a TCP
  client, a `recv()` of two bytes followed by a `recv()` whose length
  argument derives from them is the framing; a missing loop around
  either, or a missing comparison of that length with the buffer size,
  is a finding.

## Lab

```
  h1 10.14.10.10 --- gw --- sw 10.14.20.0/24:  root   10.14.20.2      the root zone
                  eth0  eth1                   res    (netlab status)  a recursive resolver
                                               and the servers of lab, net and the
                                               zones below them
```

`netlab status` prints the resolver's address and the names to try.
The addresses of the other servers are not listed: the DNS will tell
you. Each server writes what it is asked to
`/run/netlab/<node>-dns.log`, the resolver to
`/run/netlab/res-resolver.log`.

Your program is `dnsq`. The message parser, `build_query()`, `ask()`
and `main()` are given; the comment at the top of the file describes
the output and the exit statuses. You write four functions.

1. **`is_answer()` and `udp_exchange()`.** Ask the resolver:
   `./bin/dnsq RESOLVER www.<corp>` in h1, with `tcpdump -lni eth0 -vv
   port 53` running there. One query, one response. Which flags are
   set in each?
2. **The cache.** Ask again for the same name and compare the TTLs.
   Then look at the resolver's log: how many queries did it send for
   your first question, to whom, and how many for the second?
3. **Iterate by hand.** Ask the root server (10.14.20.2) for the same
   name. It answers with a referral: status, sections, exit status?
   Ask the server it names, at the address in the additional section,
   and go on until a response has `aa` and an answer. You have now
   done what the resolver's log showed. Note that these servers copy
   your `rd` flag and do nothing about it: there is no `ra`.
4. **Truncation.** Ask the server of `<corp>` that you just found for
   `pool.<corp>`. The status line has `tc` and there are no records.
   Implement **`tcp_exchange()`**; `ask()` already calls it when TC is
   set. Capture with `tcpdump -lni eth0 port 53`: the UDP exchange, the
   handshake, and then the response arriving in several segments. How
   many bytes are in the first one?
5. **Forgeries.** Ask the same server for `www.<bank>` while
   capturing. Six datagrams come back for your one query, five of them
   from a program on gw. For each: what is wrong with it? The program
   sees your query, so it could have sent a perfect forgery; it sends
   the kinds of near miss that an attacker who has to guess would
   produce. Which of the five does the kernel discard for you because
   the socket is connected, and which reach `is_answer()`? Replace
   `connect()`/`send()`/`recv()` by `sendto()`/`recvfrom()` for a
   moment and see what your program prints now. Put it back.
6. **`resolve()`.** `./bin/dnsq -i 10.14.20.2 www.<corp>` prints each
   query it sends on stderr. Compare with step 3. Then, each time
   predicting the sequence of queries before you look:
   - `intranet.<corp>`, an alias inside the zone. How many queries,
     and why not one more?
   - `docs.<corp>`, an alias into another zone.
   - `www.<shop>`, whose zone is served by a name server in `net`,
     without glue.
   - `nope.<corp>`, and `www.<corp> TXT`: two different ways of
     getting nothing.
7. **Lookups that do not end.** `loop1.<corp>` and `www.<pit>`. Ask
   the servers involved directly first, to see what each trap is made
   of. Your resolver must give up with exit status 1, quickly, and
   without sending more than a few dozen queries.
8. Compare your resolver with the real one: ask `res` for
   `www.<shop>` and `docs.<corp>` and read its log.

Then run `netlab check`.

## Review questions

<details><summary>Why does a resolver ask every server for the full name, and with RD clear?</summary>

It cannot know where the zone boundaries are. `www.corp.lab` could be
in the zone `lab`, in `corp.lab`, or in a zone `www.corp.lab` of its
own, and only the servers know. So it asks each server the real
question and lets the server answer as far as its data goes: with the
answer, or with the delegation closest to the name. (Some resolvers now
send only as many labels as the server needs to see, for privacy; that
is QNAME minimisation, and it costs extra queries exactly because of
this uncertainty.) RD is clear because the resolver is asking for the
server's own data. An authoritative server would not recurse anyway,
and a recursive one that did would answer from its cache without AA,
which is not what an iterating resolver wants to build on.
</details>

<details><summary>The referral for shop.lab names ns.host.net and has no additional section. What does the resolver do, and how could a delegation like this make it loop?</summary>

It suspends the lookup and resolves `ns.host.net`, type A, from the
root: root, the servers of `net`, the servers of `host.net`. With that
address it goes on asking for the original name. The nested lookup is
an ordinary one and can need a nested lookup itself. If `host.net`
were in turn served by `ns.shop.lab` without glue, each lookup would
wait for the other; neither can ever be answered. That is why
`resolve()` has a depth limit as well as a query limit, and why glue
is required when a zone's name server lies inside the zone.
</details>

<details><summary>An attacker who cannot see the queries wants a resolver to cache a false address for www.bank.lab. What must be guessed, and why does it not help the resolver that the true record is cached after one failed attempt?</summary>

For a forged response to be accepted it must arrive before the real
one, from the server's address, at the resolver's source port, with
the query's ID and question. The address and the question are known,
which leaves ID and port: 16 bits if the port is fixed, about 31 with
Linux's default range of random ports. A cached record would stop
further attempts for its TTL, but the attacker does not ask for
`www.bank.lab`. It makes the resolver look up `x1.bank.lab`,
`x2.bank.lab` and so on, names that are in no cache, and each forged
response carries, next to an answer for the made-up name, authority
and additional records that claim a new name server for `bank.lab` at
the attacker's address. Every attempt is a fresh race. Port
randomisation makes each race hopeless enough; the bailiwick rule
limits what a response that wins can say.
</details>

<details><summary>Which of the lab's five forged datagrams would a client accept if it checked only the ID, and what would it do with the query that is sent back to it?</summary>

All except the first: the second and third have the right ID and come
from the wrong address and the wrong port, the fourth has the right ID
and answers a different question, the fifth is the query itself. A
client on an unconnected socket that does not look at the sender takes
the second, the first to arrive with a matching ID, and prints the
forged address. A client that does check the sender is still wrong
about the fourth unless it compares the question. The echoed query
has QR clear; taken as a response it decodes as NOERROR with no
records, and the client reports that the name has no address. Each
test in `is_answer()` and the `connect()` before it removes one of
these.
</details>

<details><summary>A client reads a DNS response from TCP with one recv() of 2 bytes and one recv() of the announced length. When does that work, and what happens when it does not?</summary>

It works when each `recv()` happens to return everything asked for:
the response is small, arrived in one segment and was complete before
the call. It fails when the server writes in pieces, when the response
spans several segments and the client reads faster than they arrive,
or on a path with a small MTU. The first `recv()` may return one byte,
and the second byte of the buffer is then whatever was there before,
so the length is garbage. Or the second `recv()` returns part of the
message and the client parses a buffer whose tail is stale. The parser
then sees a truncated or corrupt message, at best. This is the most
common bug in code that puts a message protocol on a stream, and it
does not show in testing on a LAN.
</details>

<details><summary>The first run of `dnsq RESOLVER mail.corp.lab` prints a TTL of 300, the second, ten seconds later, 290. What does that tell you, and what would an authoritative server have printed?</summary>

That the second answer came from the resolver's cache. A resolver
stores a record with the time at which it expires and reports the time
remaining, so that clients and resolvers behind it do not keep the
record longer than its owner allowed. No query left the resolver for
the second question. An authoritative server has the record itself and
always sends the configured TTL, 300, with AA set. So AA and a
non-decreasing TTL identify the source of the data; `ra` without `aa`
and a TTL that counts down identify a cache.
</details>

## Going deeper

- RFC 1034, sections 4.3.2 and 5.3.3: the algorithms of a server and
  of a resolver, in two pages each. RFC 1035 for the wire format;
  RFC 7766 for DNS over TCP; RFC 6891 for EDNS
- RFC 5452, "Measures for making DNS more resilient against forged
  answers": the arithmetic of guessing, and the checks you
  implemented in `is_answer()`
- `dig +trace NAME` iterates from the root and prints each referral;
  `dig +norecurse @SERVER NAME` is your step 3
- RFC 9156 (QNAME minimisation), RFC 7873 (DNS cookies), and the
  mixed-case trick (`wWw.BaNk.LaB` in the question, compared exactly
  in the response) as further sources of unpredictability; RFC 4033
  to 4035 for DNSSEC, the only one of these that helps against an
  attacker on the path
- Loops and amplification inside resolvers: the NXNSAttack paper
  (2020) is about exactly the nested lookups for glueless name
  servers, and what happens without a limit on them
- Source to read: `unbound`'s `iterator/iterator.c` for a production
  version of your loop; musl's `src/network/res_msend.c` and
  `dns_parse.c` for a stub in two short files
