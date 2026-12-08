# 7.5 Service discovery: mDNS and SSDP

## Why this matters

Plug a printer into a home network and every laptop offers it within
seconds, with no server, no configuration and no address typed by anyone.
The printer told them, by multicast. Two protocols do nearly all of this:
**mDNS** with DNS-SD (Apple's Bonjour, Avahi on Linux, built into
Android, Windows and every Chromecast, printer and smart speaker), and
**SSDP**, the discovery half of UPnP (televisions, routers, media
servers, cameras).

For anyone examining devices they are the first thing to listen to. A
device on a LAN announces, unasked or to anyone who asks, its model, its
firmware version, its serial number, which services it runs on which
ports, and sometimes the kernel it was built on. That is an inventory of
the attack surface, delivered by the device itself.

They are also a parser exercise with a history. Both sides of mDNS parse
DNS messages sent by any host on the link, unauthenticated, and DNS has a
feature (name compression) that naive C code turns into infinite loops
and out-of-bounds reads. Bugs of exactly this kind have been found in the
DNS code of several embedded TCP/IP stacks. In this lab you write the
parser, and one device on the LAN is there to attack it.

## Concepts

### mDNS: DNS without a server

Take ordinary DNS and change three things:

- Queries are not sent to a server but to the group **224.0.0.251**
  (IPv6: `ff02::fb`), UDP port **5353**.
- Every host is the authority for its own names, and answers questions
  about them itself.
- The names live under **`.local`**, which is reserved for this.

The message format is DNS's own, unchanged. A link-local group is used on
purpose (lab 7.2): no router forwards 224.0.0.0/24, so discovery stays on
the link.

Normally answers are multicast too, so that every host hears them and
fills its cache, and a host that wants a name first *probes* for it and
picks another if someone objects (which is how a second printer becomes
`printer-2.local`). A simple client can skip all that: if a query comes
from a source port other than 5353, responders treat the asker as an
ordinary DNS client that knows nothing of mDNS and answer **by unicast**,
straight to the asking socket. This is the "one-shot" or legacy query,
and it is what `dig -p 5353 @224.0.0.251` and this lab's program send.

### The DNS message

```
 header, 12 bytes:  ID | flags | QDCOUNT | ANCOUNT | NSCOUNT | ARCOUNT     (16 bits each, big-endian)
 questions:         QNAME  QTYPE(16)  QCLASS(16)
 records:           NAME   TYPE(16)   CLASS(16)  TTL(32)  RDLENGTH(16)  RDATA
```

Records come in three sections, in this order: answer, authority,
additional. The top bit of the flags (QR) is 0 in a query, 1 in a
response.

A **name** is a sequence of labels, each a length byte (1 to 63) followed
by that many bytes, ended by a zero byte. `cam.local` is
`03 63 61 6d 05 6c 6f 63 61 6c 00`. A whole name is at most 255 bytes.

**Compression.** Names repeat a lot (`.local`, `._tcp.local`), so a name
may end, instead of with the zero byte, with a two-byte **pointer**: top
two bits 11, the remaining 14 bits an offset from the start of the
message, meaning "the rest of the name is what is written there". `c0 0c`
points to offset 12, the name in the first question, and is in almost
every DNS response ever sent.

| Type | Number | RDATA |
|---|---|---|
| A | 1 | 4 bytes, an IPv4 address |
| PTR | 12 | a name |
| TXT | 16 | strings, each a length byte and that many bytes |
| AAAA | 28 | 16 bytes |
| SRV | 33 | priority, weight, port (16 bits each), then a name |

### DNS-SD: finding services with those records

DNS-SD is a convention for using ordinary records to browse:

1. *Which kinds of service exist here?* PTR records at
   `_services._dns-sd._udp.local`, one per service type.
2. *Who offers this one?* PTR records at the type, for example
   `_http._tcp.local`, each naming an **instance**:
   `cam-7f3a._http._tcp.local`.
3. *Where is it?* The instance's SRV record gives a port and a host name;
   the host's A record gives the address.
4. *What else?* The instance's TXT record holds `key=value` strings: a
   path, a model, a version, whatever the vendor chose to publish.

Responders usually add the SRV, TXT and A records to the *additional*
section of a PTR answer to save the asker three more questions. Those
were not asked for; a careful client treats them as hints.

### SSDP

SSDP does the same job with a different toolkit: HTTP-shaped text in UDP
datagrams, to the group **239.255.255.250**, port **1900**.

```
M-SEARCH * HTTP/1.1                      NOTIFY * HTTP/1.1
HOST: 239.255.255.250:1900               HOST: 239.255.255.250:1900
MAN: "ssdp:discover"                     NT: upnp:rootdevice
MX: 2                                    NTS: ssdp:alive
ST: ssdp:all                             LOCATION: http://10.0.0.7:49152/desc.xml
                                         SERVER: Linux/3.10.40 UPnP/1.0 Vendor/1.2
```

A device multicasts `NOTIFY` when it appears and periodically after. A
client multicasts `M-SEARCH`, and matching devices answer by unicast with
an `HTTP/1.1 200 OK` carrying the same headers. `LOCATION` is the URL of
an XML description of the device and its control URLs, served over
ordinary HTTP. `SERVER` conventionally names the operating system and its
version. 239.255.255.250 is not link-local, so unlike mDNS it *can* be
routed if someone configures that.

### Trusting none of it

Nothing here is authenticated. Any host can answer any question first, or
with a lie: claim another device's name, or point a `LOCATION` at itself.
And everything in a message is a claim made by a stranger:

| The message says | What can be wrong |
|---|---|
| a label is N bytes long | fewer than N bytes are left |
| a pointer to offset X | X is past the end; X is the pointer itself; two pointers point at each other |
| the name is a few labels | followed through pointers it grows past 255 bytes, and past your buffer |
| RDLENGTH is N | the message ends sooner; or N is not what the type requires (an A record of 3 bytes) |
| ANCOUNT is N | there are fewer records than that |
| the header is 12 bytes | the datagram has 5 |

Every row is a real class of bug: an endless loop that freezes the
device, a read past the buffer that leaks or crashes, a copy past a
fixed-size name buffer that overwrites the stack. The rule is the one in
the program's header comment: every length and offset is checked against
the number of bytes that actually arrived, *before* it is used.

## In the kernel and in C

- The kernel has no part in either protocol beyond what lab 7.2 covered:
  group membership, UDP delivery to every socket bound to the port. It is
  all user space: `avahi-daemon` or `systemd-resolved` on Linux desktops,
  `mDNSResponder` on Apple systems and inside many embedded products,
  `umdns` on OpenWrt, an mDNS module in lwIP and in vendor SDKs; `miniupnpd`
  and `libupnp` for SSDP.
- A responder's socket: `SO_REUSEADDR`, `bind()` to port 5353,
  `IP_ADD_MEMBERSHIP` for 224.0.0.251 on each interface,
  `IP_MULTICAST_TTL` 255, and `IP_PKTINFO` to learn which interface a
  query came in on. Several responders can coexist on one host because
  multicast is delivered to every socket bound to the port. Unicast is
  not: a one-shot answer goes to exactly one socket, which is why a
  one-shot client must not bind to 5353.
- Name lookups reach mDNS through the name service switch: with
  `mdns4_minimal` in the `hosts:` line of `/etc/nsswitch.conf`,
  `getaddrinfo("printer.local")` asks the mDNS daemon instead of the DNS
  server.
- glibc's resolver exposes its own name decoder as `dn_expand()` and a
  record walker as `ns_initparse()` / `ns_parserr()` (`<resolv.h>`,
  `<arpa/nameser.h>`). Embedded code rarely links them and brings its own
  parser, which is where the bugs are.
- `read_name()` in this lab returns where parsing continues, which is
  *not* where the name ended once a pointer was followed: it is the byte
  after the first pointer. Mixing those two up is the commonest
  functional bug in such parsers.
- In a disassembler, a DNS name decoder is recognisable at a glance: a
  loop that loads a byte, masks it with `0xC0` and compares with `0xC0`,
  and on a match computes `((b & 0x3F) << 8) | next`. Then ask the
  questions of the table above. Is the computed offset compared with the
  message length? Is there a counter, or a rule that pointers may only go
  backwards? Is the output index compared with the buffer size on every
  label? Is `RDLENGTH` compared with the remaining length before the
  `memcpy()`? Other landmarks: port 5353 as `0x14e9` and 1900 as `0x076c`
  (byte-swapped in the `sockaddr_in`), `e0 00 00 fb` and `ef ff ff fa`
  for the groups, and the strings `_tcp`, `local`, `M-SEARCH`,
  `ssdp:discover`.
- SSDP parsers have the HTTP family of problems instead: header lines
  without a terminator, `sscanf()` into fixed buffers, and a `LOCATION`
  URL that the device or the client will then fetch, wherever it points.

## Lab

```
          gw   cam  printer  nas   tv   phone   ?
           |    |      |      |     |     |     |
 h1 -------+----+------+--- sw1 ----+-----+-----+
 .10                  10.7.5.0/24
```

A home LAN. You are h1. Apart from the gateway at 10.7.5.1, no name and
no address is given: finding them is the lab. One device is not what it
seems.

1. Listen before you speak. On h1:
   `tcpdump -l -A -ni eth0 udp port 1900 or udp port 5353`. Who is talking,
   to which groups, and what do you already learn about one device
   without sending a packet? h1 has joined neither group: why does the
   capture show the traffic?
2. Capture on phone instead (`netlab sh phone tcpdump -l -A -ni eth0 udp
   port 1900`) and read one complete exchange: the search, and the answer
   h1 could not see. Why could it not?
3. **Implement `build_query()`** in `mdnsq.c`. Send the question every
   browser starts with, while `tcpdump -lvni eth0 udp port 5353` runs on
   h1:

   ```
   netlab sh h1 ./bin/mdnsq _services._dns-sd._udp.local PTR
   ```

   Your program prints nothing yet, but tcpdump decodes the answers. To
   which address is each answer sent, and from which port?
4. Capture one answer with `tcpdump -X` and decode it by hand: the six
   header fields, the question, and the first record. Find a compression
   pointer and follow it.
5. **Implement `read_name()` and `parse_response()`.** Repeat the query,
   then browse each service type, and resolve what you find: PTR, then
   SRV and TXT for an instance, then A for its host.
6. Write the inventory: for each device its name, address, services and
   ports, and what its TXT records give away.
7. Ask for `trap.local` (type A). One device answers that name with ten
   messages that are each broken in a different way; another gives the
   one honest answer. If your program hangs, crashes or prints something
   that was not in a sound answer, find out which message did it (the
   capture has them all, and `netlab check` lists the ten). Building once
   with `make clean; make CFLAGS="-g -O1 -Wall -fsanitize=address,undefined"`
   makes out-of-bounds reads visible that otherwise pass unnoticed.
8. Which address sends the broken answers? What does that device claim
   to be when you ask it other questions?
9. Go back to the TV. From its announcements, find the kernel version it
   runs and the URL of its description. What would you look at next, and
   what did the TV need from you in order to tell you all this?

Then run `netlab check`.

## Review questions

<details><summary>A name in a response consists of the two bytes c0 0c, and offset 12 of the message holds c0 0c as well. What does a naive parser do, and what are two ways to prevent it?</summary>

It follows the pointer to offset 12, finds a pointer to offset 12, and
follows it again, forever: the device's discovery task, or the whole
device if it has one thread, hangs on one datagram from any host on the
link. Preventions: count the pointers followed in one name and give up
above a limit, or only accept pointers to an offset lower than the one
they were read from, which cannot form a cycle. A limit on the decoded
length (255 bytes) also ends the loop if every round appends at least one
label, but not for a pointer to itself, which appends nothing.
</details>

<details><summary>Why does read_name() return the offset after the first pointer rather than the offset where the name finally ended?</summary>

Because the return value tells the caller where the *next field* of the
record is, and that follows the name as it is written in place. The
pointer sends the reader elsewhere in the message, usually backwards, to
borrow the tail of an earlier name; the record's own bytes continue right
after the two pointer bytes. A parser that continues from where the
borrowed name ended reads the type, class and length of the record from
the wrong place, typically from the middle of the question section.
</details>

<details><summary>Your program asked for PTR records and a response carries an A record in its additional section. Why should a careful client not simply add that to what it reports?</summary>

Nobody asked for it, so nothing ties it to a question the client sent:
it is whatever the responder chose to include. A hostile host can attach
"gw.local A <its own address>" to an answer about something else and hope
the client caches it. Additional records are an optimisation; a client
may use them as hints for names it was about to resolve anyway, from the
responder it would have asked, but treating them as answers is how cache
poisoning works in DNS generally.
</details>

<details><summary>What can an attacker on the LAN do with mDNS, given that nothing is authenticated?</summary>

Answer for names it does not own: reply faster than, or instead of, the
real device, and so redirect "printer.local" or a service instance to
itself, receiving the print jobs or the credentials sent to the web
interface. Take names away: object to every probe, so that devices keep
renaming themselves. Feed parsers: every host that listens on 5353 parses
whatever arrives. And simply listen: the announcements and answers tell
it what is on the network. The defence is not in mDNS; it is that the
service found this way authenticates itself (TLS with a pinned or
verified certificate) and that the parser is sound.
</details>

<details><summary>Why is SSDP on a device's Internet-facing interface a problem beyond information disclosure?</summary>

It answers a small UDP request with larger answers, to whatever source
address the request carried. An attacker sends M-SEARCH requests with the
victim's address as source to thousands of such devices (lab 6.1 showed
how easy a forged UDP source is), and the devices send their answers to
the victim: a reflection and amplification attack. It is the smurf attack
of lab 7.1 with the amplification done at the application layer. SSDP
belongs on LAN interfaces only.
</details>

## Going deeper

- RFC 1035 sections 3 and 4 (names, records, the message format and
  compression), RFC 6762 (multicast DNS: read sections 5 to 8 and 18),
  RFC 6763 (DNS-SD)
- The UPnP Device Architecture document, section 1 (discovery), for SSDP
- `avahi-browse -art` and `dig -p 5353 @224.0.0.251 NAME TYPE` as
  reference clients for your own; `gssdp-discover`
- "NAME:WRECK" (Forescout and JSOF, 2021): a survey of DNS compression
  and length bugs in embedded TCP/IP stacks, with the patterns to search
  for in firmware
- `dn_expand()` in glibc's `resolv/` as a reviewed implementation of what
  you wrote
- RFC 6762 section 11: the source address checks a responder is expected
  to make, and why mDNS responses are sent with IP TTL 255
