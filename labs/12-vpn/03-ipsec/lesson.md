# 12.3 IPsec by hand: ip xfrm state and policy

## Why this matters

IPsec is the VPN of standards documents: site-to-site links between
firewalls of different vendors, the "IKEv2" entry in every phone's VPN
settings, the protection of signalling and user data in mobile
networks (VoWiFi, the links between base stations and core), and the
encryption underneath several container network overlays. You will
meet it on embedded gateways far more often than you would choose it.

It also has a reputation for being incomprehensible, which it owes to
its control plane: IKE, with its proposals, phases, identities and
dozens of daemon options. Underneath, the part that touches packets
is small and lives in the kernel: a table of keys and a table of rules
saying which packets need which keys. The IKE daemon does nothing but
fill those two tables. `ip xfrm` lets you fill them yourself, which is
what this lab does, with no daemon running. Once you can read `ip xfrm
state` and `ip xfrm policy`, every IPsec product on Linux is a program
that produces output you understand, and "the tunnel is up but nothing
passes" becomes a question about two tables and a file of counters.

## Concepts

**ESP** (Encapsulating Security Payload, IP protocol 50) is the packet
format. It has no ports; it sits directly on IP like ICMP or GRE.

```
 | IP header, proto 50 | SPI (4) | sequence (4) | IV | encrypted ... | ICV |
                                                      payload, padding,
                                                      pad length (1),
                                                      next header (1)
```

The SPI and sequence number are in the clear and authenticated. The
payload, a few padding bytes, and a one-byte "next header" field that
says what the payload is are encrypted. The ICV is the authentication
tag. With AES-GCM the IV is 8 bytes and the ICV 16. (AH, protocol 51,
authenticates without encrypting and is rarely used now.)

**Two modes.** They differ in what the payload is.

```
 transport:  | IP A>B, proto 50 | ESP | TCP header and data | trailer, ICV |
 tunnel:     | IP A>B, proto 50 | ESP | IP h1>h2 | its payload | trailer, ICV |
```

*Transport mode* protects traffic between the two machines that hold
the keys: the original IP header stays, with its protocol field
changed to 50, and everything after it is encrypted. An observer sees
who talks to whom, but not which protocol or port. *Tunnel mode*
encrypts a whole inner packet and puts a new IP header in front:
that is the site-to-site VPN, and the observer sees only the two
gateways.

**A security association (SA)** is everything needed to process ESP
packets in *one direction*: the two addresses, the SPI, the mode, the
algorithms and keys, the sequence counter and the replay window. Both
ends hold the same SA: the sender to encrypt, the receiver to decrypt.
A bidirectional connection is two SAs with different keys and SPIs.

The **SPI** (security parameter index, 32 bits) is how the receiver
finds the SA for an arriving packet: it looks up (destination address,
protocol, SPI). It is a table index and nothing more, and since it
indexes the receiver's table, the receiver is the one who chooses it
when SAs are negotiated.

**A security policy** says which traffic must be protected and how.
It has a *selector* (source and destination prefixes, optionally
protocol and ports), a *direction*, and a *template* describing the
SA the packet must use (protocol, mode, the tunnel's endpoints, a
`reqid` tying the policy to particular SAs). Linux has three
directions:

| direction | checked for | meaning of a match |
|---|---|---|
| `out` | packets about to be sent, local or forwarded | transform with an SA that fits the template, or do not send |
| `in` | received packets addressed to this machine | must have arrived through such an SA, or drop |
| `fwd` | received packets being forwarded | the same, for packets passing through |

The inbound half is easy to overlook and is half of the security.
Decrypting what arrives encrypted is not enough: a gateway must also
*refuse* a packet that claims to come from the remote LAN and arrives
in the clear, or the VPN authenticates nothing. The `in` and `fwd`
policies do that. A packet that matches no policy at all is not
IPsec's business and passes unchanged.

So one direction of a site-to-site tunnel needs: the SA on both
gateways, an `out` policy on the sending gateway, and a `fwd` policy
on the receiving one. Both directions: two SAs, each present twice,
and four policies (six with `in` policies for traffic addressed to
the gateways' own LAN addresses).

**No interface.** Classic IPsec on Linux has no tunnel device. The
routing table is consulted first and must already have a route for
the destination (here the default route); the policy then captures
the packet on its way out. Nothing in `ip route` shows that a VPN
exists, and `tcpdump` on the outgoing interface shows the packet after
encryption only. (Route-based IPsec, with `xfrm` or `vti` interfaces,
exists too and is what several newer products use.)

**Sequence numbers and replay.** Every SA numbers its packets from 1.
The receiver keeps a sliding window like the one you wrote in lab
12.2 and drops repeats. In Linux the window's size is a property of
the SA, set with `replay-window`, and for an SA added by hand it is 0
unless you say otherwise, which switches the check off. With a 32-bit
sequence number an SA must be replaced before 2^32 packets; "extended
sequence numbers" make it 64 bits.

**Where the keys come from.** Here, from you. That is fine for
learning the data plane and wrong for anything else: static keys never
change, give no forward secrecy, and with a counter-based cipher like
AES-GCM a reinstalled SA can reuse nonces (RFC 4106 requires automated
keying for that reason). In real use an IKE daemon (strongSwan,
Libreswan) authenticates the peers on UDP port 500, derives fresh
keys, and installs SAs and policies exactly as you do here, replacing
them periodically. When there is a NAT on the path, ESP cannot pass it
(no ports to translate), so both sides switch to UDP port 4500 and
carry ESP inside UDP.

**Overhead.** ESP in tunnel mode with AES-GCM adds 20 (outer IP) + 8
(SPI, sequence) + 8 (IV) + 2 (pad length, next header) + 16 (ICV) and
up to 3 bytes of padding to align the trailer to 4 bytes: 54 to 57
bytes. Transport mode saves the 20.

## In the kernel and in C

- The framework is **XFRM** ("transform"), `net/xfrm/`. The SA table
  holds `struct xfrm_state`, the policy table `struct xfrm_policy`
  (selector `struct xfrm_selector`, templates `struct xfrm_tmpl`). ESP
  itself is `net/ipv4/esp4.c`: `esp_output()`, `esp_input()`.
- Output. After the route lookup, `xfrm_lookup()` searches the `out`
  policies for the flow. On a match it resolves each template to an SA
  with `xfrm_state_find()` (by addresses, protocol, mode and reqid)
  and returns a chain of `dst_entry` objects whose output function is
  `xfrm_output()`, so that sending the packet runs the transform and
  then sends the result as a new packet. If no SA exists, the kernel
  asks a key manager for one with an `XFRM_MSG_ACQUIRE` message; with
  nobody listening the packet is dropped and `XfrmOutNoStates` counts
  it. It is never sent in the clear.
- Input. Protocol 50 is delivered to `xfrm4_rcv()` and `xfrm_input()`,
  which finds the SA by (destination, protocol, SPI), checks the
  sequence number, calls `esp_input()` to verify and decrypt, records
  the SA in the packet's `struct sec_path` (`skb_sec_path()`), and
  re-injects the inner packet. Then the ordinary path continues, and
  on it `xfrm_policy_check()` is called: with `XFRM_POLICY_FWD` in
  `ip_forward()`, with `XFRM_POLICY_IN` on local delivery. It finds
  the policy for the packet and compares the policy's templates with
  the SAs the packet actually came through.
- The counters are in `/proc/net/xfrm_stat`, and they are the first
  thing to read when IPsec drops packets silently:

  | counter | meaning |
  |---|---|
  | `XfrmInNoStates` | ESP arrived with an SPI nobody knows |
  | `XfrmInStateProtoError` | decryption or the ICV check failed (wrong key) |
  | `XfrmInStateSeqError` | sequence number outside the window or repeated |
  | `XfrmInTmplMismatch` | policy wants an SA the packet did not come through (e.g. plaintext) |
  | `XfrmInNoPols` | came through a tunnel SA, but no policy allows it |
  | `XfrmOutNoStates` | `out` policy matched, no SA for it |

- The user-space interface is netlink: `socket(AF_NETLINK, SOCK_RAW,
  NETLINK_XFRM)`, messages `XFRM_MSG_NEWSA` with a `struct
  xfrm_usersa_info`, `XFRM_MSG_NEWPOLICY` with a `struct
  xfrm_userpolicy_info` and an `XFRMA_TMPL` attribute, plus
  `XFRM_MSG_ACQUIRE` and `XFRM_MSG_EXPIRE` coming up from the kernel
  (`<linux/xfrm.h>`). Algorithms travel as `XFRMA_ALG_AEAD`: a `struct
  xfrm_algo_aead` holding the kernel crypto API name as a string
  (`rfc4106(gcm(aes))`), the key length, the ICV length and the key
  bytes. An older interface, `PF_KEY` sockets (RFC 2367), does the
  same job and is what BSD-derived tools use.
- That is also how IPsec looks from outside a daemon: `strace` or `ip
  xfrm monitor` shows the SAs with their keys as the daemon installs
  them, and in a firmware image the IKE daemon is the binary with the
  crypto API algorithm names in its strings. `ip xfrm state` prints
  the keys of every SA to root; a memory image of a gateway contains
  them.
- With AES-GCM (`rfc4106(gcm(aes))`) the key material you pass is 20
  bytes: a 16-byte AES key and a 4-byte salt that, with the 8-byte IV
  from each packet, forms the 12-byte GCM nonce. The alternative to an
  AEAD is a cipher plus a MAC: `enc 'cbc(aes)' KEY auth-trunc
  'hmac(sha256)' KEY 128`.
- NAT traversal is `encap espinudp SPORT DPORT 0.0.0.0` on the SA, and
  on the daemon's UDP socket the option `UDP_ENCAP` with
  `UDP_ENCAP_ESPINUDP`, which makes the kernel hand ESP-in-UDP on
  that socket to `xfrm_input()`.

## Lab

```
 h1 10.12.31.2 -- ra 198.51.100.1 -- core -- 203.0.113.1 rb -- h2 10.12.32.2
```

core has no routes for 10.12.x.x and is not yours to change. `netlab
status` lists the four SPIs to use. Build, with ESP:

- tunnel mode between ra and rb for 10.12.31.0/24 <-> 10.12.32.0/24;
- transport mode for TCP between the routers' public addresses on
  port 7012, where rb runs a small service.

The syntax, for one SA and one policy (`man ip-xfrm` has the rest):

```
ip xfrm state add src 198.51.100.1 dst 203.0.113.1 proto esp spi 0xSPI reqid 1 \
    mode tunnel aead 'rfc4106(gcm(aes))' 0xKEY 128
ip xfrm policy add src 10.12.31.0/24 dst 10.12.32.0/24 dir out \
    tmpl src 198.51.100.1 dst 203.0.113.1 proto esp reqid 1 mode tunnel
```

A key is `0x` and 40 hex digits: `echo 0x$(head -c 20 /dev/urandom |
od -An -tx1 | tr -d ' \n')`.

1. Before changing anything: ping h2 from h1, and capture on core.
   Where does the packet die, and what would the core's operator have
   seen if it had not?
2. One direction first. Generate a key and add the SA for ra > rb on
   *both* routers, identically. Add the `out` policy on ra. Ping h2
   from h1 and capture on core's eth1 (`tcpdump -lni eth1`): what
   arrives at rb? Read the SPI and sequence number in tcpdump's
   output. The ping still fails; find out how far the echo request
   gets (capture on h2) and what `/proc/net/xfrm_stat` on rb says.
3. Add the `fwd` policy on rb for packets from site A's LAN and repeat
   step 2. Now the request arrives at h2. Where does the reply die?
4. The other direction: a second key, the SA rb > ra on both routers,
   `out` on rb, `fwd` on ra. Ping both ways. `ip -s xfrm state` shows
   byte and packet counts per SA.
5. Measure the packet. For a default 84-byte ping, how long is the
   outer packet on core, and where does each of the extra bytes come
   from? What are the outer TTL and DF bit?
6. MTU. From h1, `ping -M do -s 1472 10.12.32.2`. Who answers, and
   with which MTU? Find the largest payload that passes and explain
   the number. Then send a 2000-byte ping without `-M do` and count
   the ESP packets on core: was the inner packet fragmented before or
   after encryption?
7. Be the core. Someone on the path sends ra a plain, unencrypted
   echo request with source 10.12.32.2 and destination 10.12.31.2.
   The check does exactly this. With your `fwd` policy on ra in place
   it must not reach h1; which counter records it? Reason about what
   would happen without the policy.
8. Replay. Look at `replay-window` in `ip xfrm state`. The check
   records one ESP packet on core and sends it to rb a second time:
   with the window at 0, h2 receives the echo request twice. Replace
   the SAs (`ip xfrm state delete src ... dst ... proto esp spi ...`,
   then add with `replay-window 64`) and watch `XfrmInStateSeqError`
   when you run the check.
9. Ping h2 from ra itself: `ping 10.12.32.2`. Which source address
   does ra use, does the policy match, and where does the packet go?
   Then `ping -I 10.12.31.1 10.12.32.2`. For the reply to be accepted,
   ra needs one more policy; add `in` policies on both routers.
10. Transport mode. `python3 lib/netlab/probe.py tcp 203.0.113.1 7012`
    from ra works already, in the clear: look at it on core. Now add
    two more SAs with the other two SPIs, `reqid 2`, `mode transport`,
    and policies whose selectors name the protocol and port:

    ```
    ip xfrm policy add src 198.51.100.1 dst 203.0.113.1 proto tcp dport 7012 dir out \
        tmpl proto esp reqid 2 mode transport
    ```

    with the matching `in` policy on rb, and the mirror images
    (`sport 7012`) for the replies. Probe again and compare the
    capture: what can the core still tell about this connection?
11. Delete ra's transport `out` policy only and probe once more. What
    happens to the SYN at rb, and why is that the behaviour you want?
    Put the policy back.
12. Delete one SA on rb (keep its policies) and ping from h2. Is
    anything sent? Which counter moves?

Then run `netlab check`.

## Review questions

<details><summary>h1 pings h2 with both SAs installed and only the two `out` policies. What happens, and which counter tells you?</summary>

ra encrypts the request and rb decrypts it: an SA is enough to
decapsulate. But the inner packet now has to be forwarded to h2, and
it carries the record of having come through a tunnel-mode SA.
`xfrm_policy_check()` in the forward path finds no policy that allows
that and drops the packet: `XfrmInNoPols` rises on rb. The rule is
"what arrives through a tunnel must be covered by a policy", so that
holding a valid SA does not let a peer inject packets for arbitrary
addresses: the `fwd` policy's selector says which inner addresses
this peer may use. It is the same job AllowedIPs does in WireGuard.
</details>

<details><summary>Why can the same SPI value be used by two different SAs on one machine, and when can it not?</summary>

The receiver looks an arriving packet up by destination address,
protocol and SPI together, so the SPI only has to be unique among the
inbound SAs for one local address and protocol. An outbound SA's SPI
lives in the *peer's* table and is chosen by the peer; it may well
equal one of your inbound SPIs. In this lab the SA "ra > rb" appears
on both routers with the same SPI because it is the same SA, held by
its sender and its receiver.
</details>

<details><summary>A site-to-site tunnel is up, hosts reach each other, but the gateways cannot ping the hosts of the other site. Why?</summary>

A packet the gateway originates gets its source address from the
outgoing route, which is the default route through the public
interface: the source is the gateway's public address. The policy's
selector is "from my LAN to the remote LAN", so it does not match,
and the packet leaves unencrypted towards a network that has no route
for the destination. Pinging from the LAN address (`ping -I`) matches
the policy. This is a property of policy-based IPsec in general and
a standard confusion on gateways: services on the gateway itself
(syslog, DNS forwarders, monitoring) need their source address set or
a policy of their own.
</details>

<details><summary>You capture on the gateway's outgoing interface to debug a tunnel and see only ESP. Where do you look to see the plaintext?</summary>

On output, the transform runs before the packet reaches the device,
so a capture on the outgoing interface sees ESP only; the plaintext is
visible on the interface the packet came in on (the LAN side), or for
local traffic on no device at all. For everything a capture cannot
show there are the per-SA counters of `ip -s xfrm state` and the drop
reasons in `/proc/net/xfrm_stat`, which together say whether a packet
matched a policy, found an SA, and survived the checks on the other
side.
</details>

<details><summary>The recorded packet in step 8 was genuine and decrypted correctly. Why is delivering it twice a security problem and not just a duplicate?</summary>

The network may duplicate packets, and protocols above IP cope with
that, but they do not defend against an adversary who chooses *which*
packet to repeat and when. A replayed datagram of a protocol without
its own sequence numbers (a UDP command, a DNS update, a SIP message)
takes effect again. The promise of an authenticated channel is that
everything delivered was sent by the peer, once; without the window
it is only "was sent by the peer at some time". The check is off by
default for hand-made SAs in Linux; an IKE daemon sets a window when
it installs its SAs.
</details>

<details><summary>In transport mode the core cannot see the TCP port. What can it still see, compared with tunnel mode?</summary>

The real endpoints (the IP header is the original one), that ESP is
in use, the SPI (so it can tell this SA's packets from the tunnel's),
the sequence numbers (so it can count packets and see loss), and
sizes and timing. In tunnel mode the addresses it sees are the
gateways', and the hosts behind them are hidden; everything else is
the same. Neither mode hides traffic volume or timing.
</details>

<details><summary>Why can ESP not pass a port-translating NAT as it is?</summary>

A NAPT needs something in the packet to tell apart the connections of
several inside hosts sharing one public address: TCP and UDP have
ports, ICMP echo has an identifier. ESP has only the SPI, which is
different in each direction and negotiated inside encrypted IKE
messages, so the NAT cannot associate an inbound packet with an
inside host. (In transport mode there is a second problem: the TCP
checksum inside covers the IP addresses and is encrypted, so nobody
on the path can fix it up after translation.) The solution is to put
ESP inside UDP on port 4500, which IKE switches to when it detects a
NAT on the path.
</details>

## Going deeper

- RFC 4301 (the architecture: SAD, SPD, processing model), RFC 4303
  (ESP), RFC 4106 (AES-GCM in ESP), RFC 7296 (IKEv2), RFC 3948 (ESP in
  UDP)
- `man 8 ip-xfrm`; `ip xfrm monitor` while a daemon brings a tunnel up
- `net/xfrm/xfrm_policy.c` (`xfrm_lookup()`, `__xfrm_policy_check()`),
  `net/xfrm/xfrm_input.c`, `net/xfrm/xfrm_replay.c`,
  `net/ipv4/esp4.c`; `Documentation/networking/xfrm_proc.rst` for
  every counter in `/proc/net/xfrm_stat`
- strongSwan's documentation, for how an IKE daemon's configuration
  maps to the SAs and policies you made here (`swanctl --list-sas`
  next to `ip xfrm state`)
- `ip link add ipsec0 type xfrm ... if_id N` and `if_id` in `man 8
  ip-xfrm`: route-based IPsec with an interface
- Lab 12.1 for the same job done with one table instead of two
