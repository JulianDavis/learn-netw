# 14.5 PPPoE: a dial-up session on an Ethernet

## Why this matters

A great many home connections — DSL, and plenty of fibre — do not just put
the customer on an Ethernet and route. They run **PPP**, the old dial-up
point-to-point protocol, *over* the Ethernet between the home router and
the provider's access concentrator. The reasons are historical and
commercial: PPP brings per-subscriber authentication (a username and
password), accounting, and clean session teardown, all of which the
provider wants and plain Ethernet does not offer. The result, PPPoE, is
why a home router has a "PPPoE username" field, why the WAN MTU is 1492 and
not 1500, and why a particular class of "big downloads stall" bugs exists.

This lab is an observation lab — there is no program to write. Two
processes, an access concentrator and a client, carry out the full exchange
on a link in front of you, and your job is to watch it with `tcpdump` and
read what goes past: the discovery handshake, the PPP negotiation, the
password crossing the wire in the clear, the address being handed out. It
ties together things from earlier modules — Ethernet framing, the idea of a
control protocol negotiating options, the MTU consequences of
encapsulation — in a protocol you will actually meet in the field.

## Concepts

### Two stages, two EtherTypes

PPPoE (RFC 2516) runs in two stages, each with its own EtherType.

**Discovery** (EtherType **0x8863**) finds a concentrator and opens a
session. Four messages, by their PPPoE *code* byte:

```
 PADI  (0x09)  client -> broadcast   "any concentrator for service X?"
 PADO  (0x07)  concentrator -> client "me; I am <AC-Name>"
 PADR  (0x19)  client -> concentrator "you, then"
 PADS  (0x65)  concentrator -> client "session <id> is yours"
 PADT  (0xa7)  either                 "tear this session down"
```

PADI is broadcast; the rest are unicast. The concentrator picks a **session
ID**, a 16-bit number carried in every later frame, which (with the two MAC
addresses) identifies the session. The messages carry **tags** — TLVs, like
LLDP's — the important ones being Service-Name (`0x0101`) and AC-Name
(`0x0102`); AC-Cookie (`0x0104`) lets the concentrator stay stateless until
the PADR comes back.

**Session** (EtherType **0x8864**) carries PPP. Each frame has a PPPoE
header (version/type `0x11`, code `0x00`, the session ID, a length) and then
a PPP frame: a **2-byte protocol number** and its payload.

### What rides inside: LCP, PAP, IPCP

Once the session is open, PPP negotiates the link with a family of control
protocols, each a code/id/length/options packet (Configure-Request 1,
-Ack 2, -Nak 3, -Reject 4, Terminate-Request 5, Echo-Request 9, ...):

- **LCP** (protocol **0xc021**) brings up the link: each side sends a
  Configure-Request listing options — the **MRU** (maximum receive unit,
  1492 here), a **magic number** to detect a looped-back link, and the
  **authentication protocol** the concentrator demands — and acknowledges
  the other's. LCP Echo-Request/Reply is the keepalive.
- **PAP** (protocol **0xc023**) authenticates: the client sends an
  Authenticate-Request with the **username and password in plain text**,
  and the concentrator answers Authenticate-Ack or -Nak. PAP hides nothing
  — anyone on the path reads the password — which is the lab's point and the
  reason CHAP (a challenge-response) and later EAP exist. Many providers
  still use PAP because the link to the concentrator is considered private.
- **IPCP** (protocol **0x8021**) assigns the IP address: the client
  Configure-Requests an address (often 0.0.0.0, "tell me"), the
  concentrator Configure-Naks with the address it wants the client to use,
  the client re-requests that, and it is acknowledged. After IPCP, IPv4
  packets (protocol **0x0021**) flow.

### The 8 bytes, and why the MTU is 1492

A session frame spends **6 bytes** on the PPPoE header and **2 bytes** on
the PPP protocol field before the IP packet starts. An Ethernet frame holds
1500 bytes of payload, so the IP packet inside PPPoE can be at most **1492**
bytes — hence the MRU of 1492 and the WAN MTU your home router sets. This
small reduction causes a classic, maddening failure: if a router in the
path cannot fragment (the DF bit is set) and the ICMP "fragment needed"
messages that should report the smaller MTU are filtered — a **PMTU black
hole**, which you built in lab 11.6 — then small packets pass and large
ones vanish, so the connection "works" but downloads and some web pages
hang. The standard fix is **MSS clamping**: the router rewrites the TCP MSS
option down to 1452 so hosts never send segments too big for the tunnel,
exactly as you did for the tunnels in module 11.

## In the kernel and in C

On Linux, PPPoE is a cooperation between user space and the kernel. The
daemon **`pppd`** (with its `rp-pppoe` or kernel-mode plugin) does the
discovery handshake and all of the PPP control-protocol negotiation — LCP,
PAP/CHAP, IPCP — over a socket of family **`AF_PPPOX`**, type
`PF_PPPOX`/`PX_PROTO_OE`, bound to a `struct sockaddr_pppox` naming the
interface, the peer MAC and the session ID. Once the session is up, `pppd`
hands the data path to the kernel modules **`pppoe.ko`** and **`ppp_generic.ko`**,
which create a `pppN` network interface; from then on the kernel
encapsulates and decapsulates session frames itself, and ordinary routing
sends traffic out `ppp0`. So the control plane is a user-space state machine
and the data plane is in the kernel — a split you also saw with WireGuard
and with DHCP clients.

This lab does not use that machinery. It would need a real DSL-style setup,
and the kernel's `AF_PPPOX` path is not available in the WSL kernel the
course is partly tested on. Instead both ends are plain `AF_PACKET`
programs (`lib/netlab/pppoe.py`) that build and parse the frames by hand and
run the state machine in user space — which is exactly what you want for
*watching* the protocol, since every byte is visible and nothing is hidden
in a kernel module. The frames on the wire are the real thing; `tcpdump`
decodes them as `pppoed` (discovery) and `pppoes` (session).

For a reverse engineer, PPPoE in a capture or a binary is easy to spot: the
two EtherTypes `0x8863`/`0x8864`, the PPPoE header's `0x11` first byte, and
the PPP protocol numbers — `c021` (LCP), `c023` (PAP), `8021` (IPCP),
`0021` (IPv4) — are distinctive constants. Firmware that speaks PPPoE will
have those numbers and the PADI/PADO/PADR/PADS codes near its Ethernet
handling.

## Lab

`netlab up 14.5`. `h1` and `bras` are wired back to back, no addresses:
this is PPP over the raw Ethernet. `bras` runs an access concentrator; `h1`
dials in every two seconds, so there is always a fresh exchange to watch.
Watch it:

```
netlab sh h1 tcpdump -i eth0 -e -XX 'pppoed or pppoes'
```

You will see a cycle each time: PADI, PADO, PADR, PADS (discovery, 0x8863),
then LCP configure-requests and acks, the PAP authenticate-request with the
username and password in clear text, the IPCP exchange that hands the
client its address, an LCP echo, a little IPv4 traffic, and finally a
terminate and a PADT. `netlab show 14.5` reminds you of the filter.

There is nothing to compile. `netlab check 14.5` confirms the exchange is
happening and then asks what you read off the wire — the AC-Name, the
session ID, the username, the **password** (the whole point: PAP shows it to
anyone watching), the assigned address, the MRU, the EtherTypes and PPP
protocol numbers, and the 1492-byte consequence of the 8-byte overhead.

## Review questions

<details><summary>Why does a PPPoE connection make the usable MTU 1492, and what goes wrong if a path cannot signal the smaller size?</summary>

A session frame carries a 6-byte PPPoE header and a 2-byte PPP protocol
field before the IP packet, inside the 1500-byte Ethernet payload — so at
most 1492 bytes are left for IP. If a host elsewhere sends a 1500-byte
packet with DF set toward the tunnel, the entry router must drop it and
return an ICMP "fragmentation needed, MTU 1492". When those ICMP messages
are filtered (a PMTU black hole), the sender never learns to go smaller:
small packets get through and large ones disappear, so the link seems up
but large transfers stall. The usual fix is MSS clamping — rewriting the
TCP MSS option down so hosts never offer segments too big for 1492.
</details>

<details><summary>PAP sends the password in clear text. Given that, why is it still widely used, and what replaced it where it is not?</summary>

The link PAP runs on is the single hop between the subscriber's router and
the provider's concentrator — a dedicated line, not a shared medium — so
the provider treats it as private and the cleartext password as acceptable.
Where that assumption does not hold, **CHAP** replaces PAP: the
concentrator sends a challenge and the client returns a hash of the
challenge and the secret, so the secret never crosses the wire, and the
exchange cannot be replayed. **EAP** generalises this further for enterprise
and wireless. The lab uses PAP precisely so you can see the password go by
and understand why the alternatives exist.
</details>

<details><summary>What identifies a particular PPPoE session, and why can a concentrator serve many clients on one Ethernet with one AC-Name?</summary>

A session is identified by the **session ID** (assigned in the PADS)
together with the two MAC addresses. The AC-Name is just a label the
concentrator advertises; many clients can open sessions with the same
concentrator, each getting a distinct session ID, and every session frame
carries that ID so the concentrator can tell the sessions apart even though
they share the wire and the name. It is the same idea as a TCP connection
being identified by its four-tuple rather than by the server's name.
</details>

## Going deeper

- RFC 2516 (PPPoE), RFC 1661 (PPP and LCP), RFC 1332 (IPCP), RFC 1334 /
  RFC 1994 (PAP and CHAP)
- `pppd`, the `rp-pppoe` plugin, and `pppoe-discovery` as the real client;
  `tcpdump -v 'pppoed or pppoes'` for the full decode
- The kernel's `drivers/net/ppp/pppoe.c` and the `AF_PPPOX` /
  `struct sockaddr_pppox` interface (`include/uapi/linux/if_pppox.h`)
- PPPoE's relatives: L2TP (lab 11.5) for carrying PPP across an IP network,
  and PPPoA (PPP over ATM) on older DSL
- MSS clamping with `iptables -t mangle ... TCPMSS --clamp-mss-to-pmtu`,
  and the PMTU black-hole lab (11.6) for the failure it prevents
