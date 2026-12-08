# 12.2 Writing a VPN: TUN, UDP and an authenticated cipher

## Why this matters

Take the user-space tunnel of lab 11.4, swap the TAP device for a TUN
device and the VXLAN header for encryption, and you have the data path
of every user-space VPN: OpenVPN, wireguard-go, the proprietary client
on a vendor's gateway, the "secure tunnel" in an IoT device's
firmware. A read from a TUN descriptor, a call into a cipher, a
`sendto()`; and the reverse.

The cipher is the part people worry about and it is the part that is
almost never wrong: it comes from a library and has test vectors. What
goes wrong is the 200 lines around it. Where the nonce comes from and
whether it can repeat. What is authenticated and what is merely
transmitted. In which order a receiver checks things, and what state a
datagram can change before it has been verified. Whether a recorded
datagram can be sent again. Those are protocol decisions, visible in a
disassembly as a handful of compares and shifts around the call to the
cipher, and they are where the vulnerabilities in home-grown VPNs and
"encrypted" device protocols are found.

So in this lab the cipher is given, and you write the rest, against an
independent implementation of the same protocol and against a tester
that forges, replays and mangles datagrams.

## Concepts

**The data path.**

```
 kernel routes a packet into tun0
   -> read(tun) returns the IP packet
   -> seal: header + encrypt(packet) + tag
   -> sendto(sock, peer)                       UDP on the real network
                                               ...
   <- recvfrom(sock)
   <- open: check header, verify tag, decrypt, check counter
   <- write(tun): the kernel receives the packet on tun0
```

The TUN side is lab 10.1. Routes, addresses and the firewall treat
tun0 as an ordinary interface; nothing in the kernel knows there is a
VPN.

**An AEAD cipher** ("authenticated encryption with associated data")
does two jobs with one key. *Seal* takes a key, a nonce, the plaintext
and some associated data, and returns the ciphertext plus a short
**tag**. *Open* takes the same inputs and returns the plaintext only if
the tag is the right one for exactly that key, nonce, associated data
and ciphertext. Change one bit of any of them and open fails without
producing anything. The associated data is not encrypted: it is for a
header that the receiver must read before it can decrypt, but that
must not be alterable.

ChaCha20-Poly1305 (RFC 8439) is the AEAD of WireGuard, TLS 1.3 and
SSH: a 32-byte key, a 12-byte nonce, a 16-byte tag. ChaCha20 produces
a key stream from (key, nonce, block counter) that is XORed onto the
plaintext; Poly1305 computes the tag over associated data and
ciphertext with a one-time key taken from the first key stream block.

**The nonce rule.** A (key, nonce) pair must never seal two different
messages. If it does, both were XORed with the same key stream, so the
XOR of the two ciphertexts is the XOR of the two plaintexts; and the
Poly1305 key was the same for both, which lets an attacker solve for
it and forge tags. Nothing in the cipher prevents this. The protocol
has to.

This lab's protocol makes the nonce from the datagram header:

```
 byte 0      type, 1
 byte 1      sender ID, 0 or 1
 bytes 2-3   zero
 bytes 4-11  counter, big-endian, starting at 1, +1 per datagram
 then        ciphertext (as long as the IP packet) and 16-byte tag
```

Both directions use the same key, so the sender ID is what keeps a's
datagram number 5 and b's datagram number 5 from using the same nonce.
The counter does the rest, as long as a sender never goes backwards.
The header is also passed as associated data, so the tag covers it.

**Replay.** Authentication proves that a datagram was made by a holder
of the key. It does not prove that it was made *now*: someone who
records a valid datagram can send it again, and it is still valid.
Replayed, a packet that says "open the door" or "transfer" or simply a
TCP segment or DNS answer takes effect twice. The receiver therefore
remembers which counters it has accepted.

Remembering all of them is impossible, and insisting on strictly
increasing counters would drop every packet that the network reorders.
The standard answer is a **sliding window**: the highest counter
accepted so far (`top`) and a bitmap for the 64 counters ending there.

```
 counter > top              new: accept, slide the window up to it
 top - 63 <= counter <= top accept if its bit is clear, then set it
 counter < top - 63         too old to tell: drop
```

**Order of checks.** The counter in a datagram is just bytes until the
tag has verified. If a receiver moved its window on an unverified
counter, one forged datagram with counter 2^60 would make every later
genuine datagram "too old": a permanent denial of service for the
price of one packet. So: verify first, then consult and update the
window. (IPsec and WireGuard look at the window *before* decrypting as
well, to discard obvious replays cheaply, but they update it only
after the tag has verified.)

**What this toy lacks.** One static key, shared by both ends, used
forever:

- No **forward secrecy**. Whoever obtains the key, at any time, can
  decrypt every datagram ever recorded.
- No protection against **restarts**. A restarted sender begins again
  at counter 1, with the same key: nonces repeat, and the peer's window
  rejects everything until the counter has caught up. A restarted
  receiver has an empty window and accepts old recordings again.
- No **identities**: either end can impersonate the other to itself
  (hence the sender ID check), and a third member is impossible.
- Counters and state that only ever grow stale have no way to be
  renewed.

All four have one cure, and it is the reason real VPNs have a
handshake: agree on *fresh* keys for every session, from ephemeral
values, authenticated by long-term keys. New keys make counters start
at 1 safely, give each direction its own key, and make old recordings
useless once the session keys are erased. WireGuard's handshake (lab
12.1) and IKE (lab 12.3) are that step. What you write here is what
runs after it: WireGuard's transport data message is this lab's
datagram with a session index in place of the sender ID.

**Overhead.** Outer IPv4 header 20, UDP 8, this header 12, tag 16:
56 bytes. The TUN device's MTU has to be 56 less than what the path
carries, or the outer datagrams get fragmented.

## In the kernel and in C

- `chapoly.h` in the lab directory is a complete ChaCha20-Poly1305 in
  about 200 lines:

  ```c
  void chapoly_seal(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aadlen, const uint8_t *plain, size_t len);
  int  chapoly_open(uint8_t *out, const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aadlen, const uint8_t *sealed, size_t len);
  ```

  `seal` writes `len + 16` bytes; `open` takes ciphertext plus tag and
  returns 0 or -1. It compares tags in constant time and is otherwise
  written to be read, not to be fast or side-channel hardened. Real
  programs call libsodium's
  `crypto_aead_chacha20poly1305_ietf_encrypt()`, OpenSSL's
  `EVP_chacha20_poly1305()`, or in the kernel
  `chacha20poly1305_encrypt()` (`lib/crypto/`), which is what
  WireGuard uses.
- Recognising it in a binary. ChaCha20: the four constants
  `0x61707865 0x3320646e 0x79622d32 0x6b206574` ("expand 32-byte k"
  in ASCII), and quarter rounds that rotate by 16, 12, 8 and 7.
  Poly1305: the key is "clamped" with the mask
  `0x0ffffffc0ffffffc0ffffffc0fffffff`, and the arithmetic is modulo
  2^130 - 5, which shows up as 26-bit limbs (`& 0x3ffffff`) and
  multiplications by 5. Optimised builds use SIMD and look nothing
  like the C, but the constants are still there. Once you have found
  the cipher, the interesting code is its caller: follow the nonce
  argument back to where it comes from.
- The window is two words:

  ```c
  struct replay { uint64_t top; uint64_t seen; };   /* bit i: top - i accepted */
  ```

  Sliding it is `seen = seen << shift | 1`. In C a shift of a 64-bit
  value by 64 or more is undefined behaviour, and the x86 `shl`/`shr`
  instructions use only the low six bits of the count for 64-bit
  operands, so `seen << 64` leaves `seen` unchanged instead of clearing
  it. A window that is not cleared on a large jump remembers counters
  that were never seen, at their old bit positions: genuine datagrams
  get dropped. The same bug in the other direction (bits that should
  be set and are not) is a replay hole. Handle `shift >= 64`
  separately. The Linux kernel's version of this for ESP is
  `xfrm_replay_check()` and `xfrm_replay_advance()` in
  `net/xfrm/xfrm_replay.c`; WireGuard's, with a much larger window, is
  `counter_validate()` in `drivers/net/wireguard/receive.c`. RFC 6479
  describes the algorithm for windows wider than one word.
- The loop is `poll()` over two descriptors, as in lab 11.4. `read()`
  on a TUN descriptor returns exactly one packet; `write()` injects
  exactly one. `recvfrom()` returns one datagram. There is no framing
  to do and no partial read to handle, but every length is
  attacker-controlled: a datagram can be 0 bytes, or 11, or 27 (a
  header and an incomplete tag). Check the length before touching the
  header, and before computing `len - 12 - 16` in an unsigned type.
- The socket is unconnected and the receiver takes datagrams from any
  source address. That is deliberate: the tag, not the address,
  identifies the peer, and an address check adds nothing that the key
  does not already give (compare lab 11.4, where the address was the
  only check there was, and was worthless against a spoofed source).
- The counter is sent big-endian by this protocol; build it with
  shifts, not with a cast. (WireGuard's is little-endian and its nonce
  is four zero bytes followed by the counter; neither choice matters
  as long as both ends agree and the value never repeats.)
- The TUN device is created with `IFF_TUN | IFF_NO_PI` and disappears
  when the process exits, taking its addresses and routes with it.

## Lab

```
 a 192.0.2.1 ---- 192.0.2.2 b
 tun0 10.12.20.1                tun0 10.12.20.2
```

`netlab status` prints the commands: b runs the course's
implementation, `vpnpeer.py serve`, which prints a line for every
datagram it rejects and why; a runs your `minivpn`. Both read the
shared key from the file `netlab status` names. Start b's end in a
terminal of its own and leave it running.

1. Read the comment at the top of `minivpn.c`, then `chapoly.h`'s. Build
   (`make`) and run the skeleton: it exits with "run: not implemented".
2. **TODO 1, `put_header()` and `get_counter()`.** Twelve bytes.
3. **TODO 3, `seal_packet()`, and the TUN half of TODO 5, `run()`.**
   Start minivpn, configure tun0 on a, and ping 10.12.20.2. Nothing
   comes back yet, but b's terminal tells you whether your datagrams
   are accepted, and `tcpdump -lni eth0 -X udp port 7000` on a shows
   them. Find the header. How long is the datagram for one echo
   request, and can you see any part of the ICMP packet in it?
4. **TODO 4, `open_packet()`, without the replay check, and the socket
   half of `run()`.** Ping in both directions.
5. Make deliberate mistakes, one at a time, and read what b reports:
   pass no associated data to `chapoly_seal()`; send the counter
   little-endian; do not increment the counter. Which of them would
   you have noticed if the other end had been a second copy of your
   own program?
6. **TODO 2, `replay_ok()`,** and call it in `open_packet()` in the
   right place. To test it, stop `vpnpeer.py serve` on b and use its
   `probe` mode, which sends hand-made datagrams carrying an echo
   request and reports whether a reply came back:

   ```
   netlab sh b python3 lib/netlab/vpnpeer.py probe 1 7000 192.0.2.1 7000 KEYFILE \
       10.12.20.2 10.12.20.1 ok:1000 ok:1000 ok:1002 ok:1001 ok:900
   ```

   Expected: reply, none, reply, reply, none. Then try the forgeries:
   `flip:N` (a ciphertext bit), `tagflip:N`, `hdrflip:N` (the counter
   changed after sealing), `self:N` (your own sender ID), `type:N`,
   `short:LENGTH`. After `tagflip:1099511627776`, is `ok:2000` still
   answered?
7. The window's edges: `ok:3000 ok:2937 ok:2936`, then `ok:3064
   ok:3063 ok:3000`, then `ok:9000 ok:8990`. Predict each result
   before you run it.
8. MTU. With b's `serve` running again and both tun devices at their
   default MTU, `ping -s 1472 10.12.20.2` from a and capture on eth0.
   What leaves? Set both tun devices to the largest MTU that avoids
   it, and check with `ping -M do` at exactly that size.
9. Restart. Send a few hundred pings through the tunnel (`ping -c 300
   -i 0.01 10.12.20.2`), then stop minivpn, start it again and
   configure tun0 again. Ping a from b and read b's terminal. Why are
   a's datagrams rejected, when will they be accepted again, and what
   is wrong with them even then? What could someone with a recording
   of b's earlier datagrams do to a right now?

Then run `netlab check`. It starts both ends itself, with its own
device name and port, so stop nothing for it.

## Review questions

<details><summary>Why does the header have to be associated data, when the counter in it is already the nonce and a wrong nonce makes decryption fail anyway?</summary>

For the counter alone it would indeed fail either way: a changed
counter means a different nonce, and the tag does not verify. But the
nonce covers only what is actually used as nonce, by an
implementation that actually uses the received bytes. Authenticating
the whole header as associated data ties *everything* the receiver
acts on (type, sender ID, reserved bytes, any field added later) to
the tag, independently of how the nonce is built. Protocols that
authenticated "the important part" and later gave meaning to an
unauthenticated field are a recurring source of vulnerabilities.
In the lab, leaving the associated data out is caught only because
the other end is a different implementation: two copies of the same
mistake interoperate perfectly.
</details>

<details><summary>A forged datagram with counter 2^40 arrives. Walk through what a receiver does that checks the window before the tag, and what yours does.</summary>

The careless receiver sees a counter above `top`, slides the window
to 2^40, then finds that the tag is wrong and drops the datagram. The
window stays where the forger put it. Every genuine datagram now has a
counter far below `top - 63` and is dropped as too old, until the
sender has transmitted 2^40 packets: the tunnel is dead, and the
attacker needed no key, only the ability to send one UDP datagram to
the port. Your receiver verifies the tag first, fails, and returns
before the counter is ever looked at. Looking at the window first is
fine (and real implementations do it to save the decryption); what
must wait for the tag is the *update*.
</details>

<details><summary>Why is 900 dropped after 1002 was accepted, although it was never seen?</summary>

The receiver has 64 bits of memory, covering 939 to 1002. It cannot
know whether 900 was accepted before, and "cannot know" has to mean
"no": accepting it would let an attacker replay anything older than
the window. The price is that a genuine packet delayed by more than
64 positions is lost, which upper layers handle as any other loss.
The window size is a trade between memory and tolerance for
reordering: 64 is plenty for one path, too little when packets are
spread over several CPUs or links, which is why WireGuard keeps
several thousand bits.
</details>

<details><summary>After a restart of minivpn, the peer drops its datagrams as too old. Suppose you "fix" that by making the peer accept a counter of 1 as a reset. What have you built?</summary>

A replay hole and a nonce-reuse machine. Anyone can send the recorded
first datagram of an old run, the peer resets its window, and the
whole recorded session can be replayed in order. And the restarted
sender is sealing new packets under (key, 1), (key, 2), ... which it
already used for different packets: an observer who XORs old and new
ciphertexts with equal counters gets the XOR of the plaintexts, and
can recover the Poly1305 keys to forge datagrams. The problem cannot
be fixed at the receiver, and not properly at the sender either
(saving the counter to disk fails on a crash, a restored backup or a
cloned VM image). A fresh key per run, from a handshake, removes the
problem instead of managing it.
</details>

<details><summary>Both ends hold the same key. Why can a not simply be fed its own datagrams, and what would happen without the sender ID check?</summary>

A datagram that a sealed is valid under the shared key, so if an
attacker sends it back to a's port, the tag verifies. Without the
check, a would decrypt its own packet and inject it into tun0 as if
the peer had sent it: a reflection attack. In this protocol the
sender ID is in the authenticated header, and a receiver accepts only
the *other* ID, so its own datagrams are rejected. The ID also keeps
the two directions' nonces apart. Real protocols derive a separate
key for each direction, which achieves both without a field.
</details>

<details><summary>The tunnel's outer datagrams are UDP. What does that mean for a TCP connection running inside it when the path loses a datagram?</summary>

The inner packet is lost, and the inner TCP retransmits it, exactly
as if a link had dropped it. The VPN does nothing, and that is the
right behaviour: it offers the same unreliable packet service as any
link. A VPN that carried packets over TCP would retransmit the lost
datagram itself and stall everything behind it, while the inner TCP,
seeing only delay, retransmits too; the two control loops fight, and
throughput collapses under loss. This is why VPNs use UDP when they
can and fall back to TCP only to get through restrictive firewalls.
</details>

## Going deeper

- RFC 8439: ChaCha20 and Poly1305, with the test vectors `chapoly.h`
  checks itself against
- RFC 4303 section 3.4.3 (ESP's anti-replay window) and RFC 6479 (the
  same without bit shifting, for large windows)
- The WireGuard white paper, section 5.4 (transport data messages):
  what this lab's datagram becomes with session keys
- Joux, "Authentication Failures in NIST version of GCM": what nonce
  reuse costs in another AEAD; the Poly1305 case is the same idea
- `lib/netlab/vpnpeer.py`: the other implementation, in Python, and the
  probe that tests yours
- `drivers/net/wireguard/receive.c`, `counter_validate()`, and
  `net/xfrm/xfrm_replay.c` for the kernel's two replay windows
- libsodium's documentation on AEAD constructions and nonce handling
