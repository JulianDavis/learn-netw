# 14.5 PPPoE: a dial-up session on an Ethernet

## Why this matters

PPP is the protocol of the modem era: two machines at the ends of one
serial line agree on parameters, one proves who it is, and they tell
each other their IP addresses. The line went away and PPP stayed,
because providers had built authentication, accounting and address
assignment around it. PPPoE puts PPP frames into Ethernet frames so
that the same machinery works over DSL and many fibre lines. It is why
a home router has a field for a "PPPoE user name", why its WAN
interface is called ppp0 and has an MTU of 1492, and why a class of
"small pages load, big downloads hang" faults exists (lab 11.6).

You will meet it from two sides. In firmware, a router's WAN bring-up
is this exchange, and the credentials sit in the configuration in a
form the device can replay. On the wire, the exchange is unencrypted,
and with PAP the password crosses it as text.

This is an observation lab: there is nothing to program. A client and
an access concentrator run the whole exchange over and over, and you
read it off the wire byte by byte.

## Concepts

**Two stages, two EtherTypes.** Ethernet is a shared medium with no
notion of a connection; PPP needs exactly one peer. So PPPoE first
finds a peer and agrees on a number that marks the frames of this
"line" (discovery, EtherType 0x8863), then carries PPP frames tagged
with that number (session, EtherType 0x8864).

**The PPPoE header** is six bytes and is the same in both stages:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------+-------+---------------+-------------------------------+
| ver 1 | type 1|     code      |          session ID           |
+-------+-------+---------------+-------------------------------+
|            length             |  payload ...
+-------------------------------+
```

The first byte is always 0x11. `length` counts the payload only, not
these six bytes. It is needed because Ethernet pads short frames to 60
bytes and the receiver must know where the payload ends. (A veth pair
does not pad, so in this lab you see the frames at their true size.)

**Discovery** is four frames, told apart by the code byte:

| Code | Name | From, to | Says |
|---|---|---|---|
| 0x09 | PADI | client, broadcast | is there a concentrator for this service? |
| 0x07 | PADO | concentrator, client | here is one, and its name |
| 0x19 | PADR | client, concentrator | I choose you |
| 0x65 | PADS | concentrator, client | your session ID is in this header |
| 0xa7 | PADT | either, the other | the session is over |

The session ID is 0 in PADI, PADO and PADR. The payload of a discovery
frame is a list of **tags**: type (16 bits), length (16 bits), value.

| Tag | Name | Use |
|---|---|---|
| 0x0101 | Service-Name | which service; empty means "any". Required in all four |
| 0x0102 | AC-Name | the concentrator's name, in PADO |
| 0x0103 | Host-Uniq | chosen by the client, returned unchanged: matches answers to requests |
| 0x0104 | AC-Cookie | chosen by the concentrator in PADO; the client must return it in PADR |

The AC-Cookie exists because a PADI is a broadcast that anyone can send
with any source address. A concentrator that allocated a session per
PADI could be exhausted by one host. Instead it computes the cookie
from the client's MAC address and a secret, stores nothing, and
allocates only when a PADR brings the cookie back, which proves that
the sender receives frames at that address. It is the same idea as a
TCP SYN cookie (lab 6.3).

**The session stage.** Code is 0, the session ID is the one from the
PADS, and the payload is a PPP frame: a 16-bit protocol number and the
data. A session is identified by the ID *and* the two MAC addresses.
The framing that PPP has on a serial line (the `ff 03` address and
control bytes, the checksum) is not there: Ethernet does that job.

| PPP protocol | What |
|---|---|
| 0xc021 | LCP, Link Control Protocol |
| 0xc023 | PAP, Password Authentication Protocol |
| 0xc223 | CHAP, Challenge Handshake Authentication Protocol |
| 0x8021 | IPCP, the control protocol for IPv4 |
| 0x0021 | an IPv4 packet |
| 0x8057, 0x0057 | IPv6CP, and an IPv6 packet |

The numbers have a pattern: a network protocol is 0x0nnn and its
control protocol is the same number plus 0x8000.

**The control protocols share one packet format**: code (1 byte),
identifier (1 byte), length (2 bytes, counting these four), data. For
LCP and IPCP the data of a Configure packet is a list of options, each
type (1 byte), length (1 byte, counting type and length), value.

| Code | Name | Meaning |
|---|---|---|
| 1 | Configure-Request | these are the options I want for *my* direction |
| 2 | Configure-Ack | agreed; repeats the options |
| 3 | Configure-Nak | I know the option but not with that value; use the value in here |
| 4 | Configure-Reject | I do not do these options at all; ask again without them |
| 5, 6 | Terminate-Request, -Ack | close |
| 9, 10 | Echo-Request, -Reply | keepalive (LCP only) |

Each side sends its own Configure-Request and answers the other's, so a
negotiation is two independent exchanges that cross on the wire. The
identifier matches an answer to its request. A protocol is "open" when
each side has both sent and received a Configure-Ack.

**The order** is fixed: LCP, then authentication, then the network
control protocols, then data.

1. *LCP* (RFC 1661). Options you will see: 1, the MRU (Maximum Receive
   Unit, the largest PPP payload the sender is prepared to receive); 3,
   the authentication protocol the sender *demands of the other side*
   (the value is that protocol's number, `c0 23` for PAP); 5, a magic
   number, a random value by which an end recognises its own frames
   coming back on a looped line. An LCP Echo-Reply carries the
   replier's magic number.
2. *PAP* (RFC 1334). One Authenticate-Request (code 1): a length byte
   and the user name, a length byte and the password. The answer is
   Authenticate-Ack (2) or -Nak (3) with a message. Nothing is hashed
   or encrypted. With CHAP the concentrator sends a random challenge
   and the client answers with a hash over the challenge and the
   secret, so the secret does not cross the wire; someone who captures
   the exchange can still test password guesses against it offline.
3. *IPCP* (RFC 1332). Option 3 is the sender's IP address. A client
   that has none asks for 0.0.0.0. The concentrator answers with a
   Configure-Nak that contains the address to use, the client asks
   again with that address, and gets a Configure-Ack. This is how PPP
   assigns addresses: by correcting a request. The concentrator's own
   Configure-Request tells the client the address of the far end.
   There is no netmask and no gateway, because a point-to-point link
   has exactly one neighbour. (DNS servers travel in options 129 and
   131 in the same way.)

**Eight bytes.** Each IP packet is preceded by 6 bytes of PPPoE header
and 2 bytes of PPP protocol. An Ethernet payload is at most 1500 bytes,
so an IP packet over PPPoE is at most 1492, and RFC 2516 forbids
negotiating an MRU above that. A TCP connection through such a link can
use segments of 1492 - 20 - 20 = 1452 bytes. Hosts behind the router
have an MTU of 1500 and do not know about the smaller link; they find
out through path MTU discovery, and when the ICMP errors that it needs
are filtered, you have the black hole of lab 11.6. That is why routers
with a PPPoE uplink clamp the MSS of forwarded SYNs to 1452.

## In the kernel and in C

This lab's two ends are Python programs on `AF_PACKET` sockets
(`lib/netlab/pppoe.py`), so that the course does not depend on `pppd`
being installed and every byte is produced by code you can read. The
frames are real PPPoE. A real client splits the work differently:

- **Discovery is done in user space**, by `pppd`'s pppoe plugin, on an
  `AF_PACKET` socket bound to protocol `ETH_P_PPP_DISC` (0x8863): the
  same kind of socket as in lab 1.2.
- **The session is handed to the kernel.** The plugin creates
  `socket(AF_PPPOX, SOCK_STREAM, PX_PROTO_OE)` and calls `connect()`
  with a `struct sockaddr_pppox` (`<linux/if_pppox.h>`) that holds the
  session ID, the concentrator's MAC address and the interface name:

  ```c
  struct pppoe_addr {
      sid_t         sid;              /* session ID, network byte order */
      unsigned char remote[ETH_ALEN];
      char          dev[IFNAMSIZ];
  };
  struct sockaddr_pppox {
      __kernel_sa_family_t sa_family;     /* AF_PPPOX, 24 */
      unsigned int         sa_protocol;   /* PX_PROTO_OE, 0 */
      union { struct pppoe_addr pppoe; /* ... */ } sa_addr;
  } __attribute__((packed));              /* 30 bytes */
  ```

  This `connect()` sends nothing. It registers the session with
  `drivers/net/ppp/pppoe.c`, which from then on takes the frames with
  EtherType 0x8864, this session ID and this peer (`pppoe_rcv()`) and
  prepends the six-byte header to what is sent (`__pppoe_xmit()`).
- **The socket is a PPP channel.** `ioctl(fd, PPPIOCGCHAN, &idx)`
  returns its channel number. `pppd` opens `/dev/ppp` and attaches to
  the channel with `PPPIOCATTCHAN`; through that descriptor it reads
  and writes PPP frames beginning with the protocol number. LCP, PAP,
  CHAP and IPCP are all done there, in user space. Writing the six
  bytes `c0 21 01 01 00 04` to it puts a frame on the wire with the
  Ethernet and PPPoE headers added by the kernel.
- **The interface is a PPP unit.** `PPPIOCNEWUNIT` on another
  `/dev/ppp` descriptor creates `ppp0` (`ppp_generic.c`), and
  `PPPIOCCONNECT` joins the channel to it. After IPCP, `pppd` sets the
  addresses and the MTU and brings the interface up. From then on IP
  packets routed to ppp0 leave as session frames with protocol 0x0021
  without passing through `pppd`, and received ones enter the stack
  through `ppp_input()`. Frames of control protocols still go up to
  `pppd`.
- A new unit has an MTU of 1500. The kernel does not know that the
  channel under it costs 8 bytes; it is `pppd` that sets 1492, from the
  negotiated MRU. A PPPoE client that forgets this lets the stack build
  1500-byte packets for a link that carries 1492.
- The kernel listens to discovery frames for one purpose: a PADT for a
  session it knows closes that session (`pppoe_disc_rcv()`).

The structures and constants to recognise, all in
`<linux/if_pppox.h>`:

```c
struct pppoe_tag { __be16 tag_type; __be16 tag_len; char tag_data[]; };
struct pppoe_hdr {
    __u8   type : 4, ver : 4;       /* one byte, 0x11 */
    __u8   code;                    /* PADI_CODE 0x09, PADO_CODE 0x07, ... */
    __be16 sid;
    __be16 length;
    struct pppoe_tag tag[];
} __attribute__((packed));
```

In a disassembler a PPPoE client is: `socket(17, 3, 0x6388)` (the
EtherType byte-swapped by `htons()` on a little-endian machine) and
`socket(24, 1, 0)`; the string `/dev/ppp`; ioctls whose request numbers
have 0x74 (`'t'`) in the second byte, such as 0x80047437
(`PPPIOCGCHAN`), 0x40047438 (`PPPIOCATTCHAN`), 0xc004743e
(`PPPIOCNEWUNIT`) and 0x4004743a (`PPPIOCCONNECT`); a dispatch on the
bytes 0x07, 0x65 and 0xa7 after a comparison of the first byte with
0x11; and comparisons with 0xc021, 0xc023, 0xc223 and 0x8021, often as
a `switch`. Tag parsers are a loop that reads two 16-bit values and
advances by four plus the second. As always, look at what bounds that
loop: `tag_len` comes from the network.

Where the credentials are: `pppd` reads them from
`/etc/ppp/pap-secrets` or `chap-secrets`, or from options given on its
command line by the router's configuration system. Both PAP and CHAP
need the password itself on the client, so firmware cannot store only a
hash of it.

## Lab

```
  h1 eth0 ------------ eth0 bras       no IP addresses on either interface
  client                    access concentrator
```

The client dials, sends one UDP datagram through the session, gets one
back, hangs up, and starts again two seconds later. Everything the
check asks about is different each time the lab is built. (The
concentrator's log would tell you some of it. Read the frames.)

```
netlab sh h1 tcpdump -l -i eth0 -e -n -XX 'pppoed or pppoes'
```

`pppoed` and `pppoes` are the pcap filter words for the two
EtherTypes. Their order matters: after `pppoes`, the rest of a filter
expression is matched against the PPP payload, so `pppoes or pppoed`
finds only session frames. `-XX` prints every frame in hex from the
Ethernet header on, which is what you need here.

An example to read along with. This is a PADO; your names and numbers
differ:

```
02 00 00 00 01 00  02 00 00 00 02 00  88 63      to h1, from bras, discovery
11 07 00 00 00 31                                ver/type, PADO, session 0, 49 bytes follow
01 02 00 11  6f 70 65 6e 72 65 61 63 68 2d 62 72 61 73 2d 32 38
                                                 AC-Name, 17 bytes: "openreach-bras-28"
01 01 00 04  76 6f 69 70                         Service-Name, 4 bytes: "voip"
01 03 00 04  f0 5e 7b a8                         Host-Uniq, as the client sent it
01 04 00 08  47 85 e5 bc 2f c4 a0 e9             AC-Cookie
```

1. **Discovery.** Capture one cycle. Find the four frames by their
   code byte. Which of them is a broadcast? Which carry a non-zero
   session ID? Decode the tags of the PADI and the PADO by hand, as
   above.
2. **Host-Uniq and AC-Cookie.** Compare both across two cycles. One
   changes each time and one does not. Why is that what you would
   expect from what each is for?
3. **LCP.** The first session frames are two Configure-Requests, one
   from each side. Decode the options of both. Which side asks for an
   authentication protocol, and whom does that oblige to authenticate?
   Then find the two Configure-Acks and compare each with the request
   it answers.
4. **PAP.** Find the frame with protocol `c0 23` and code 1 and read
   the user name and the password out of the hex column, using the two
   length bytes. Then look at the ASCII column.
5. **IPCP.** Four packets concern the client's address: request, Nak,
   request, Ack. Write down the address in each. One more
   request and Ack go the other way: whose address is that?
6. **Data.** Find a frame with protocol `00 21`. What follows is an
   ordinary IPv4 header. Compare three lengths: the IP total length,
   the PPPoE length, and the size of the Ethernet payload. How long an
   IP packet makes the Ethernet payload exactly 1500?
7. **Keepalive and teardown.** The Echo-Request and the Echo-Reply each
   carry four bytes. Where have you seen each value before? Then the
   end: which protocol closes the PPP link, and which frame ends the
   PPPoE session? Who sends it?
8. **Be a client by hand.** A PADI needs no state. Send one with an
   empty Service-Name from h1 while you capture, with h1's MAC address
   (from your capture) as the source:

   ```
   netlab sh h1 python3 lib/netlab/inject.py eth0 \
     "ffffffffffff 020000000100 8863 1109 0000 0004 0101 0000"
   ```

   You get a PADO of your own. Now send a PADR: destination bras's
   address, code `19`, the same single tag and no AC-Cookie. Look at
   the end of `/run/netlab/bras-pppoe-ac.log`. What did the
   concentrator do, and what is an attacker who sends PADIs from
   forged source addresses missing?

Then run `netlab check`.

## Review questions

<details><summary>A capture from a customer's line shows frames with EtherType 0x8864 only, and you joined after the session began. What can you still learn, and what not?</summary>

The session ID and both MAC addresses, from any frame. All data, since
nothing is encrypted: every `00 21` frame is a plain IP packet. LCP
echoes with both magic numbers. What you cannot learn is what was only
said at the beginning: the AC-Name and service (discovery), the
negotiated options, the user name and password (PAP is sent once), and
the addresses assigned by IPCP, although the IP headers of the data
frames show the client's address anyway. If you can make the session
restart, for example with a forged PADT, which needs only the session
ID and the addresses and is not authenticated, you see all of it.
</details>

<details><summary>The concentrator's LCP Configure-Request contains option 3 with value c0 23. The client would rather use CHAP. What can it send, and who decides?</summary>

A Configure-Nak with option 3 and the value it would accept (`c2 23 05`
for CHAP with MD5). That is a suggestion: the concentrator may send a
new Configure-Request with CHAP, or insist on PAP, and then the client
either agrees or the link does not come up. The side that demands
authentication decides what it accepts as proof. A client that accepts
whatever is demanded can be downgraded to PAP by anyone who can answer
its PADI first, and will then hand over its password in clear text;
that is why `pppd` has `refuse-pap`.
</details>

<details><summary>Why is the MTU of a PPPoE interface 1492, and which three places in a home network have to know?</summary>

Six bytes of PPPoE header and two of PPP protocol come out of the 1500
bytes of Ethernet payload. (1) The ppp interface's MTU, so that the
router's own packets fit; the kernel does not set it by itself. (2) LCP,
where each side announces an MRU of at most 1492, so that the far end
does not send more. (3) The hosts behind the router, which have an MTU
of 1500 and learn the smaller one only through ICMP "fragmentation
needed" from the router, or never, if that is filtered. MSS clamping on
the router (1452) covers TCP for that third case.
</details>

<details><summary>Two clients on the same Ethernet segment dial the same concentrator. What keeps their frames apart, and what does Host-Uniq add?</summary>

During the session: the session ID together with the client's MAC
address, which are in every frame. During discovery there is no session
ID yet, and PADO and PADS are addressed to the client's MAC address,
which is enough between two machines. Host-Uniq is for several PPPoE
clients behind *one* MAC address (a router that opens two sessions, or
a client that retries): each puts its own value in PADI and PADR and
takes only the answers that return it.
</details>

<details><summary>IPCP gave the client an address but no netmask and no gateway. How does it route?</summary>

A point-to-point interface has one neighbour, so there is nothing to
resolve and no on-link prefix to describe. The interface gets the local
address and the peer's address (`ip addr add LOCAL peer REMOTE dev
ppp0`), which creates a host route to the peer, and the default route
simply names the device: `ip route add default dev ppp0`. No ARP
happens: the interface has the flag `NOARP`, and the "next hop" is
whatever is at the other end of the session.
</details>

## Going deeper

- RFC 2516 (PPPoE; section 7 for the MRU), RFC 1661 (PPP and LCP: the
  option negotiation state machine in section 4), RFC 1332 (IPCP),
  RFC 1334 (PAP), RFC 1994 (CHAP), RFC 4638 (an MTU of 1500 over
  PPPoE on links that carry larger Ethernet frames)
- `drivers/net/ppp/pppoe.c` and `ppp_generic.c`;
  `Documentation/networking/ppp_generic.rst` describes channels, units
  and the `/dev/ppp` ioctls
- `pppd`'s source, `pppd/plugins/pppoe/`: `discovery.c` is the
  discovery stage on a packet socket, `plugin.c` the hand-over to the
  kernel
- On a machine with `pppd` and a PPPoE server installed, the same
  exchange between real implementations, with `ppp0` at each end;
  compare its LCP options with the ones here
- Lab 11.5: L2TP, which was designed to carry PPP sessions across an
  IP network, from the concentrator to the provider that authenticates
  them
- Lab 11.6: the black hole that an MTU of 1492 produces when ICMP is
  filtered, and MSS clamping
