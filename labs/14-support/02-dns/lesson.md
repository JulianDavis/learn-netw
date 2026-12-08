# 14.2 DNS: from a query to an iterative resolver

## Why this matters

Almost every connection a machine makes starts with a name turned into an
address, and that translation is the one step most people never see. It is
also, for someone examining a network, a rich seam: the queries a host
sends are a record of what it talks to, the answers decide where it goes,
and the whole thing runs over UDP with nothing but a 16-bit number to tie
an answer to a question. Understand how a resolver really works — the walk
from the root down through referrals, the difference between asking a
server that *knows* and one that merely *recurses for you* — and both the
operational picture and the attacks (cache poisoning, off-path spoofing)
stop being mysterious.

You wrote a DNS message parser already, in lab 7.5, for mDNS: names,
labels, compression pointers, the record format. This lab reuses that and
builds the part above it: forming a query, reading a full response with its
three sections, and then resolving a name yourself from the root, following
referrals and chasing aliases, the way a real resolver does.

## Concepts

### The message, recalled

A DNS message is a 12-byte header and then four sections:

```
 ID        16   chosen by the asker, echoed in the answer
 flags     16   QR (query/response), Opcode, AA, TC, RD, RA, RCODE, ...
 QDCOUNT   16   questions (usually 1)
 ANCOUNT   16   answer records
 NSCOUNT   16   authority records
 ARCOUNT   16   additional records
 ... QDCOUNT questions:  QNAME QTYPE(16) QCLASS(16)
 ... then ANCOUNT + NSCOUNT + ARCOUNT records:
         NAME TYPE(16) CLASS(16) TTL(32) RDLENGTH(16) RDATA
```

The flags you care about: **QR** (0 query, 1 response), **AA**
(authoritative answer: the responding server is a source of truth for this
name, not a cache), **TC** (truncated: the answer did not fit, ask again
over TCP), **RD** (recursion desired: set by a client asking a resolver to
do the work), **RA** (recursion available), and the 4-bit **RCODE**:
`NOERROR` 0, `SERVFAIL` 2, `NXDOMAIN` 3 (no such name), `REFUSED` 5.

A name is labels, each a length byte (1–63) and that many bytes, ending
with a zero; or ending with a 14-bit **compression pointer** (top two bits
`11`) that says "the rest is written at this offset". Record types here:
A (1, an address), NS (2, a name server), CNAME (5, an alias), SOA (6), TXT
(16).

### Recursive versus iterative

There are two very different jobs a DNS server can do, and the same wire
format serves both.

An **authoritative** server knows a *zone* — `corp.lab`, say — and answers
for the names in it, with AA set. Ask it about a name in a zone it has
*delegated* to someone else, and it does not answer: it **refers** you,
returning NS records in the authority section naming the servers of the
child zone, and, when it can, their addresses as A records in the
additional section ("glue"). Ask it about a name it knows nothing about and
it refuses.

A **recursive** server (a *resolver*) answers for everything, by doing the
walk for you. You set RD; it starts at a root server, follows the referrals
down to the authoritative server for the name, gets the answer, caches it,
and hands it back with RA set. This is what the resolver in `/etc/resolv.conf`
does. The client's side is trivial — one query, one answer — which is why
the C library's resolver is so simple.

The walk itself — start at the root, follow referrals — is **iterative
resolution**, and in this lab you write it:

```
. (root)              --(ask: www.corp.lab A)-->  "lab? ask ns.nic.lab at 10.14.20.x"
ns.nic.lab            --(ask: www.corp.lab A)-->  "corp.lab? ask ns1.corp.lab at 10.14.20.y"
ns1.corp.lab          --(ask: www.corp.lab A)-->  "www.corp.lab A 10.14.30.80"  (AA)
```

Each server either answers or points you one step closer. You ask each the
*full* name, with RD clear (you are doing the recursing, not them). Two
complications: a **CNAME** says the name is an alias for another, and you
must resolve the target (possibly in a different zone, so from the root
again); and a referral may give a name server *without* glue, in which case
you must resolve that server's own name before you can ask it — a lookup
inside a lookup.

### TC and TCP

UDP answers are capped: 512 bytes unless the client advertised a larger
buffer with EDNS(0). An answer that does not fit comes back with **TC**
set and almost empty; the client re-sends the query over **TCP**, where
every message is preceded by a 16-bit length and there is no size limit.
The lab's `pool` name has forty A records precisely so its answer overflows
512 bytes and forces the TCP path.

### Trusting the answer

Over UDP, nothing authenticates a response. A server's answer and a forged
one look identical except for two things the forger must match: the **16-bit
ID** and the **source port** the query went out from. An *off-path*
attacker — one who cannot see the query — must guess both, 32 bits in all,
before the real answer arrives, for each attempt. This is why a resolver
must choose a **random** ID and a **random source port** (the lab checks
that yours do), and why cache poisoning (Kaminsky, 2008) was such a threat
when resolvers used a fixed port and a predictable ID. The lab runs a
forger on the path's router that tries five classic tricks — wrong ID,
wrong source address, wrong source port, an answer to a different question,
and your own query echoed back — and a correct client rejects all of them.

## In the kernel and in C

The query builder is small: a 12-byte header with the RD bit if you want
recursion, then the name as length-prefixed labels, then QTYPE and QCLASS.
The ID must come from `getrandom(2)`, not `rand()`: it is the main thing an
attacker has to guess.

Reading a UDP answer, `connect()` the socket to the server even though UDP
is connectionless. It sends nothing, but it makes the kernel drop datagrams
from any other address or port, and deliver an ICMP "port unreachable" as
an `ECONNREFUSED` from `recv()` — so a closed port is an immediate failure,
not a timeout. You still must check `is_answer()` on what arrives, because
the kernel's address filter does not check the DNS ID or the question.

The TCP path is a lesson in stream framing. TCP has no message boundaries;
`recv()` returns whatever bytes have arrived, which may be one byte of the
length prefix, or three messages at once. You read exactly two bytes for
the length, then exactly that many for the message, looping because each
`recv()` may give you less than you asked for. The lab's authoritative
server deliberately sends its TCP answer in several small pieces, with the
length prefix split across two of them, so a client that assumes one
`recv()` equals one message fails.

The iterative resolver is a recursion in C, and the thing to watch is the
stack: a `struct msg` holding a parsed response is about 50 KiB, so you
`malloc`/`free` them rather than putting them on the stack, especially
since `resolve()` calls itself to look up a glueless name server. The
bounds that keep it from running forever — a cap on total queries, on
CNAMEs followed, on recursion depth — are not decoration: the lab has a
zone whose server refers every query back to itself, and a pair of CNAMEs
that point at each other, and without the caps your program hangs or
overflows its stack on them.

## Lab

`netlab up 14.2`. `h1` (you) reaches a LAN of name servers through a router:
a root server, a recursive resolver, and the authoritative servers for
`.lab`, `.net` and the zones below them. `netlab show 14.2` lists the names
to try; the servers' addresses it makes you discover with your own tool.

Write `dnsq.c` — four `TODO`s, on top of the parser and query builder, which
are given. Two modes:

```
netlab sh h1 ./labs/14-support/02-dns/bin/dnsq  SERVER NAME [TYPE]   # ask one server
netlab sh h1 ./labs/14-support/02-dns/bin/dnsq -i ROOT   NAME [TYPE]  # resolve it yourself
```

Ask the resolver and watch one query go out and the answer come back
(`netlab sh h1 tcpdump -i eth0 -n port 53`). Ask the root server the same
name and see it refer you instead of answering. Then run `-i` and watch, on
the router, the sequence of queries your own resolver sends as it walks
from the root down. Try an alias (`intranet.<corp>`), a cross-zone alias
(`docs.<corp>`), a delegated zone whose server has no glue (`www.<shop>`),
and the two traps (`loop1.<corp>` and `www.<pit>`).

`netlab check 14.2` runs all of this — the forger included — and then asks
what you learned.

## Review questions

<details><summary>Why does an iterative resolver send its queries with RD clear, and ask each server the full name rather than one label at a time?</summary>

RD ("recursion desired") asks the server you query to do the walk for you.
A resolver doing the walk itself does not want that — it wants each server
to answer only for what it knows and otherwise refer — so it clears RD.
(Set RD against an authoritative-only server and it simply ignores the bit.)
And DNS is not resolved label by label: there is no "ask about `lab`, then
about `corp`". You ask every server the *whole* name; each either answers
it or refers you to servers for a zone that is a closer ancestor of it.
Zone cuts do not have to fall on every label, so walking labels would be
wrong as well as slow.
</details>

<details><summary>A referral names ns.host.net as the server for a zone but includes no address for it. Why might the glue be missing, and what must the resolver do?</summary>

Glue (an A record for the name server in the additional section) is only
required, and only trusted, when the name server's name is *inside* the
zone being delegated — `ns1.corp.lab` serving `corp.lab` — because then no
one else can tell you its address yet. When the server's name is in another
zone (`ns.host.net` serving `shop.lab`), that zone's own servers are
authoritative for its address, so the delegating server leaves the glue
out. The resolver must pause the current lookup, resolve `ns.host.net`'s A
record from the root, and only then continue. This is the lookup-inside-a-
lookup your `resolve()` handles with a depth-limited recursive call.
</details>

<details><summary>With a random 16-bit ID and a random source port, how many answers must an off-path attacker send, on average, to poison one lookup — and why does TCP change the picture?</summary>

The forger must match the ID (16 bits) and the source port (16 bits):
2^32 combinations, so on the order of a few billion packets must arrive
before the real answer, for a single query — and if it loses the race the
name is cached and the window shuts for the TTL. That is what makes
off-path poisoning impractical when both are random (it was practical when
the port was fixed: only 2^16 to guess). Over TCP the attacker would also
have to guess the sequence numbers of an established connection it cannot
see, which is far harder still; this is one reason resolvers can be pushed
to TCP, and why DNS cookies and DNSSEC exist for the cases that remain.
</details>

## Going deeper

- RFC 1034 (concepts: zones, delegation, resolution) and RFC 1035 (the
  message format and the resolver algorithm, section 7); RFC 7766 for DNS
  over TCP
- `dig +trace example.com` does exactly what your `-i` mode does, and
  `dig +norecurse @<server>` asks one server without recursion; compare
  their output to yours
- `unbound` and `BIND` as recursive resolvers; `nsd` and `knot` as
  authoritative servers, to see the two roles as separate programs
- The Kaminsky attack (2008) and the move to source-port randomisation;
  RFC 5452 (resilience against forged answers), DNS cookies (RFC 7873)
- DNSSEC (RFC 4033–4035) for authenticated answers, and the reasons it is
  still not universal; EDNS(0) (RFC 6891) for larger UDP answers
- glibc's `res_send()` / `res_query()` in `resolv/`, and `getaddrinfo`'s
  path down to them, as the client side you reimplemented
