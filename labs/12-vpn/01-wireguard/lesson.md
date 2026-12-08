# 12.1 WireGuard: keys, peers and cryptokey routing

## Why this matters

The tunnels of module 11 move packets between sites and protect
nothing. A VPN is a tunnel whose two ends have proved who they are to
each other and whose contents nobody in between can read or change.

WireGuard is the one to learn first. It is in the Linux kernel, on
every phone and desktop system, inside most commercial VPN services
and "mesh VPN" products, and increasingly in routers and embedded
gateways, because it is small: one UDP port, one fixed set of
cryptographic primitives, no negotiation, a configuration that is a
list of public keys. Its entire kernel implementation is a few
thousand lines.

Small does not mean obvious. WireGuard has no usernames, no
certificates, no "connect" and no "connected". It has peers, and a
table that ties IP prefixes to peers and works as routing table and
packet filter at once. Nearly every WireGuard problem in practice is a
misunderstanding of that table, so this lab builds a site-to-site
tunnel and a roaming client by hand, without the `wg-quick` wrapper
that normally hides the steps.

## Concepts

**The interface.** `ip link add wg0 type wireguard` creates a device
that looks like the TUN device of lab 10.1 from the outside: layer 3,
point-to-point, no link-layer addresses (`link/none`), IP packets in
and out. What a TUN device hands to a program, wg0 hands to the
WireGuard code in the kernel, which encrypts and sends the result as
UDP. One interface serves any number of peers.

**Keys.** Every interface has a Curve25519 key pair: a 32-byte private
key that never leaves the machine, and the 32-byte public key computed
from it. A **peer** is another device's public key. That is the whole
identity model: "the device that holds the private key for this public
key". Public keys are exchanged out of band, the way SSH host keys
are; there is no certificate authority and no in-band way to learn a
key.

**A peer entry** on an interface has:

- the peer's *public key*;
- *AllowedIPs*: a list of prefixes;
- optionally an *endpoint*: the IP address and UDP port where the peer
  can currently be reached;
- optionally a *persistent keepalive* interval and a *preshared key*.

**Cryptokey routing.** AllowedIPs is used in both directions:

```
 sending    packet for D is routed into wg0
            -> longest-prefix match of D in all peers' AllowedIPs
            -> encrypt for that peer, send to its endpoint
            (no match: the packet is refused)

 receiving  datagram arrives, decrypts under peer P's session
            -> source address S of the inner packet
            -> is S inside P's AllowedIPs?  yes: deliver   no: drop
```

So for a peer, AllowedIPs means "the addresses that live behind this
peer": packets *to* them go to it, and packets *from* it may only
claim those sources. A received packet is thereby tied to a key: if a
packet from 10.12.2.7 comes out of wg0, it was sent by the holder of
the private key that 10.12.2.0/24 is assigned to.

Note what AllowedIPs is not: it does not put anything into the
kernel's routing table. The routing table decides whether a packet
goes to wg0 at all; AllowedIPs then decides which peer. For traffic
between two LANs you therefore need, for each direction, three things:

1. on the sending router, a route for the destination into wg0;
2. on the sending router, the destination inside the peer's
   AllowedIPs;
3. on the receiving router, the *source* inside the sender's
   AllowedIPs.

(`wg-quick` adds the routes of point 1 from the AllowedIPs
automatically, which is why people believe AllowedIPs are routes.)

**Endpoints and roaming.** An endpoint is where to send encrypted
packets for a peer. It need not be configured on both sides. A peer
without an endpoint cannot be contacted first, but as soon as a valid
packet arrives from it, WireGuard records the source address and port
of that packet as the peer's endpoint, and does so again whenever they
change. A laptop that moves from one network to another just keeps
sending; the server follows it after the first authenticated packet.
Only the key identifies a peer, never the address.

**The handshake.** Before data flows, the two sides run a
one-round-trip key exchange (the Noise protocol framework's `IK`
pattern) in which each proves possession of its private key and both
derive fresh session keys from ephemeral keys:

| type | message | UDP payload |
|---|---|---|
| 1 | handshake initiation | 148 bytes |
| 2 | handshake response | 92 bytes |
| 3 | cookie reply (only under load) | 64 bytes |
| 4 | transport data | 32 bytes + packet, padded to a multiple of 16 |

Every message starts with its type in one byte and three zero bytes.
A data message then carries the receiver's 32-bit session index, a
64-bit counter (the nonce, and the basis of replay protection), and
the packet encrypted and authenticated with ChaCha20-Poly1305. A
keepalive is a data message with an empty packet: 32 bytes.

Session keys are replaced by a new handshake every two minutes while
traffic flows, and discarded after three. Recorded traffic cannot be
decrypted later by someone who obtains a device's private key, because
the session keys came from ephemeral keys that no longer exist.

**Silence.** WireGuard does not answer anything it cannot
authenticate. A handshake initiation must carry a MAC keyed with the
responder's public key; without it the packet is dropped without
reply. To a port scanner, or to anyone who does not know the server's
public key, the port looks closed-and-filtered. And an idle tunnel
sends nothing at all: there is no connection state to keep alive,
unless you ask for it with `persistent-keepalive`, which a client
behind NAT needs so that the NAT mapping (lab 8.3) stays open for
packets from the server.

**What an observer sees.** UDP datagrams between two addresses, with
recognisable first bytes (1, 2, 4) and sizes; when and how much. Not
the inner addresses, not the contents, and not the peers' public keys
(the initiator's is encrypted in the handshake).

## In the kernel and in C

- The driver is `drivers/net/wireguard/`. `device.c` registers the
  link kind "wireguard"; the device has type `ARPHRD_NONE`, flags
  `IFF_POINTOPOINT | IFF_NOARP`, and MTU 1420: 1500 minus 80, the
  overhead with an IPv6 outer header (40 + 8 UDP + 32). Over IPv4 the
  overhead is 60.
- Transmit: `wg_xmit()` looks the destination up in the AllowedIPs
  trie (`wg_allowedips_lookup_dst()`, `allowedips.c`). No peer: the
  packet is dropped with `-ENOKEY` and an ICMP host-unreachable goes to
  its sender; a local `ping` prints "Required key not available". With
  a peer, the packet is queued, encrypted on a worker
  (`send.c`), and sent by `send4()`/`send6()` in `socket.c` through
  `udp_tunnel_xmit_skb()`. A route lookup for the *endpoint* happens
  there, with the interface's fwmark if one is set (lab 12.4).
- Receive: `wg_socket_init()` opens kernel UDP sockets for IPv4 and
  IPv6 on the listen port and sets `wg_receive` as their `encap_rcv`.
  `receive.c` dispatches on the first byte. For a data message it finds
  the session by receiver index (`peerlookup.c`), decrypts, checks the
  counter against a sliding window, and then calls
  `wg_allowedips_lookup_src()`: if the peer found for the inner source
  address is not the peer whose key decrypted the packet, the packet
  is dropped and counted in the interface's receive errors.
- `noise.c` is the handshake, `cookie.c` the MACs and the cookie reply
  that makes a client prove it can receive at its source address when
  the server is under load, `timers.c` the retransmission and rekeying
  timers: a handshake is retried every 5 seconds for up to 90; a new
  one starts 120 seconds into a session; a session is unusable after
  180.
- Configuration is generic netlink, family "wireguard"
  (`<linux/wireguard.h>`): `WG_CMD_SET_DEVICE` and `WG_CMD_GET_DEVICE`
  with nested attributes `WGDEVICE_A_PRIVATE_KEY`,
  `WGDEVICE_A_LISTEN_PORT`, `WGDEVICE_A_FWMARK`, `WGDEVICE_A_PEERS`;
  per peer `WGPEER_A_PUBLIC_KEY`, `WGPEER_A_ENDPOINT` (a
  `struct sockaddr_in` or `sockaddr_in6`), `WGPEER_A_ALLOWEDIPS`,
  `WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL`, and flags
  `WGPEER_F_REMOVE_ME` and `WGPEER_F_REPLACE_ALLOWEDIPS`. `wg(8)` is a
  thin front end to that, and `lib/netlab/wg.py` in this repository
  speaks it in 250 lines if you want to see the messages.
- `wg` configures only the WireGuard part. Addresses, link state and
  routes are `ip`'s business. `wg-quick up wg0` reads
  `/etc/wireguard/wg0.conf`, does both, and adds a route for every
  AllowedIPs prefix.
- The private key is stored in kernel memory and returned by
  `WG_CMD_GET_DEVICE` to root. `wg show` hides it; `wg showconf` prints
  it. On an embedded device, look for it in the configuration store:
  44 base64 characters ending in `=`.
- User-space implementations (wireguard-go, BoringTun, and many
  vendor forks) are a TUN device plus a UDP socket, the loop of lab
  11.4. In a binary, WireGuard is recognisable by the protocol's
  constant strings, which are hashed into every handshake:
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, `WireGuard v1 zx2c4
  Jason@zx2c4.com`, `mac1----`, `cookie--`; by ChaCha20's `expand
  32-byte k`; and by comparisons of a received datagram's length with
  148 and 92.

## Lab

```
 h1 10.12.1.2 -- ra 198.51.100.1 --+
                                   core --+-- 192.0.2.10 (eth0)   road
 h2 10.12.2.2 -- rb 203.0.113.1  --+      +-- 198.18.0.10 (eth1)
```

core knows nothing about 10.12.x.x. road is a laptop with two ways
out and prefers eth0. Build, with interfaces named wg0: ra 10.12.0.1/24
and rb 10.12.0.2/24, both listening on UDP 51820, joined site to site
for 10.12.1.0/24 and 10.12.2.0/24; and road 10.12.0.3/24, which
reaches 10.12.1.0/24 through ra and nothing else through the VPN.

Use `wg` from wireguard-tools. Where it is not installed,
`python3 lib/netlab/wg.py` understands `genkey`, `pubkey`, `set` and
`show wg0` (also `show wg0 dump`) with the same arguments.

1. Make a key pair for each of the three machines: `wg genkey` prints
   a private key, `wg pubkey` reads one and prints the public key.
   Decide which of the six strings may appear in another machine's
   configuration.
2. On ra: create wg0, `wg set wg0 private-key FILE listen-port 51820`,
   give it its address and bring it up. Look at `ip -d link show wg0`
   and at `wg show`. Do the same on rb.
3. Make them peers: on each, `wg set wg0 peer <the other's public key>
   endpoint <its address>:51820 allowed-ips <its wg0 address>/32`.
   Start `tcpdump -lni eth0 udp port 51820` on core *before* anything
   else, wait, then ping 10.12.0.2 from ra. What was sent before the
   ping? Note the sizes of the first two datagrams and of the ones
   that follow, and the first byte of each (`-x`).
4. Ping h2 from h1. It fails. Work through the three conditions in
   Concepts one at a time and observe how each missing one fails:
   the error a ping from ra itself (`ping -I 10.12.1.1 10.12.2.2`)
   prints while rb's LAN is not in ra's AllowedIPs; and the receive
   error counter of `ip -s link show wg0` on rb while h1's LAN is not
   in rb's AllowedIPs for ra.
5. With h1 pinging h2, look at the capture on core again. Which
   addresses are visible? How long is the UDP payload that carries one
   84-byte echo request, and where do the extra bytes come from?
6. On rb, add an address ra was never told about and send from it:
   `ip addr add 10.12.99.9/32 dev lo`, `ping -I 10.12.99.9 10.12.1.2`.
   Capture on h1. Where is the packet dropped, and by which rule?
   Remove the address again.
7. road: create wg0 with its key and address. road knows where ra is;
   ra cannot know where a laptop is. Configure the peer entries
   accordingly (one of them without `endpoint`), give road a route for
   10.12.1.0/24 into wg0, and ping h1 from road. Then `wg show` on ra:
   what has it filled in for road?
8. Check with `ip route get 10.12.2.2` on road that traffic for site B
   does not use the VPN.
9. The laptop changes networks: `ip link set eth0 down` on road. Ping
   h1 again, and look at `wg show` on ra. What changed, what did you
   have to reconfigure, and what would an attacker need in order to
   redirect road's traffic the same way? Bring eth0 back up and
   restore its default route (`ip route add default via 192.0.2.254
   metric 100`).
10. Let everything go idle and watch core for a minute. Then `wg set
    wg0 peer <ra's key> persistent-keepalive 25` on road and watch
    again: size and interval of what you see.
11. From road, send ra's WireGuard port something that is not
    WireGuard: `python3 lib/netlab/probe.py udp 198.51.100.1 51820
    hello`. Compare the outcome with a port nobody listens on (51821).

Then run `netlab check`. It takes road's eth0 down and up again
itself.

## Review questions

<details><summary>h1 pings h2 and nothing comes back. `wg show` on both routers shows a recent handshake. Name the three things to check, and how each failure shows itself.</summary>

On ra: a route for 10.12.2.0/24 into wg0 (`ip route get 10.12.2.2`);
without it the packet leaves by the default route in the clear and
core discards it. On ra: 10.12.2.0/24 in rb's AllowedIPs; without it
wg0 refuses the packet (h1 gets "destination host unreachable" from
ra). On rb: 10.12.1.0/24 in ra's AllowedIPs; without it rb decrypts
the packet, finds that its source address does not belong to the peer
that sent it, drops it, and counts a receive error on wg0. Then the
same three for the reply, with the roles swapped.
</details>

<details><summary>ra has no endpoint for road, and it works. What would happen if road had none for ra either?</summary>

Neither side could send the first packet: a peer without an endpoint
has nowhere to send a handshake initiation. WireGuard would refuse
packets for that peer until one arrives from it. One side must know
where the other is, and that side must speak first; from then on the
other learns the address from authenticated packets. For a server and
roaming clients that is natural. Two peers that are both behind NAT
need a third party to tell them each other's current address, which is
what mesh VPN products add around WireGuard.
</details>

<details><summary>Someone sets `allowed-ips 0.0.0.0/0` for rb on ra "to be safe". What changes?</summary>

ra now accepts packets with *any* source address from rb, so rb (or
whoever controls it) can send packets into site A that claim to come
from anywhere, including from site A's own addresses or from road.
The filter half of cryptokey routing is gone for that peer. Also, a
prefix can belong to only one peer on an interface: 0.0.0.0/0 on rb
competes with every other peer's prefixes by longest match, so more
specific ones still win, but anything not covered elsewhere is now
sent to rb if a route leads it into wg0.
</details>

<details><summary>road moves to another network and ra follows without any reconfiguration. Why is that not a way to hijack the tunnel?</summary>

ra updates a peer's endpoint only when it receives a packet that
authenticates under that peer's current session keys. To produce one,
an attacker needs those keys, which come out of a handshake that
requires road's private key. Replaying a recorded genuine packet from
another address does not work either: its counter has been seen, and
the replay window rejects it before the endpoint is touched.
</details>

<details><summary>What does core learn from the traffic, and what does it not?</summary>

It learns the public addresses and ports of the endpoints, that the
protocol is WireGuard (message type bytes and the characteristic
148- and 92-byte handshake), when handshakes happen, and the timing
and padded sizes of all packets. It does not learn the inner addresses
or anything of the contents, and it cannot identify the peers by key:
the responder's public key is never sent, and the initiator's is sent
encrypted.
</details>

<details><summary>A year from now ra is decommissioned carelessly and its private key leaks. Can someone who recorded today's traffic read it?</summary>

No. The data was encrypted under session keys derived from ephemeral
Diffie-Hellman keys that both sides generated for that handshake and
erased afterwards; ra's long-term key was used to authenticate the
handshake, not to transport the session keys. This is forward
secrecy. What the leaked key does allow is impersonating ra from now
on, so it must be removed from every peer's configuration. Contrast
with lab 12.2, where one static key encrypts everything.
</details>

## Going deeper

- Jason A. Donenfeld, "WireGuard: Next Generation Kernel Network
  Tunnel" (the white paper): protocol, timers and cryptokey routing in
  20 pages
- `drivers/net/wireguard/`: start with `device.c`, `receive.c`,
  `allowedips.c`; `include/uapi/linux/wireguard.h` for the netlink
  interface with a worked example in its header comment
- `man 8 wg`, `man 8 wg-quick`; the `wg-quick` shell script itself is
  short and shows every `ip` and `nft` command it runs
- The Noise Protocol Framework specification, for where `IK` and the
  handshake's properties come from
- RFC 6479, the anti-replay window algorithm WireGuard uses
- Lab 12.4 for full tunnels, fwmarks and leaks; lab 12.5 for what goes
  wrong
