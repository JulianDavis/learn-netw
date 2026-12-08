# Plan for modules 4-16

Modules 0-8, 10-12 and 14 are written and pass `netlab selftest` (lab 6.3
excepted, see module 6). This document lists the labs still to write, the
runner work they need, the order to build them in, and the decisions that are
still open. Batches A (modules 4 and 5), B (modules 6 and 7), C (modules 8 and
10), D (modules 11 and 12) and E (module 14) are done and awaiting feedback;
batch F is next.

Lab lists are the intended scope, not a contract. A lab may be split or merged
when it is written, but a topic listed here should not silently disappear.

Legend for the **Type** column: **O** observe and answer questions,
**K** configure, **C** write C, **B** break/fix.

## Build order

Each batch is written, run through `selftest` and `selftest --unsolved`, then
handed over for feedback before the next one starts.

| Batch | Modules | Why this order |
|---|---|---|
| A (done) | 4 IPv4/IPv6, 5 Routing | Everything later needs routed topologies |
| B (done) | 6 Transport, 7 Multicast | Complete the protocol basics |
| C (done) | 8 Netfilter/NAT, 10 Virtual devices | Needed by tunnels, VPNs and the capstone |
| D (done) | 11 Tunnels, 12 VPNs | Build directly on TUN/TAP and routing |
| E (done) | 14 Support protocols | Small, self-contained; needed by the capstone |
| F | 9 Kernel internals | First batch that must run in the VM, not WSL |
| G | 13 WiFi | Needs the largest runner change (simulated radios) |
| H | 15 Embedded devices | Depends on almost everything above |
| I | 16 Capstone | Last |

Module 9 is deliberately late: it reads better once the learner has used the
things it explains, and it is the first module that can crash the VM.

## Runner work

| Change | Needed by | Notes |
|---|---|---|
| `net.router()` and a chain/triangle topology helper | 4, 5 onward | **Done**: `net.router()`, `net.chain()`, `net.autoroute()`. No triangle helper; labs that need one build it from `net.link()` |
| `services` helper: start a daemon in a node, track it, stop it on `down` | 5 (optional FRR), 13, 14, 16 | **Done** as `Node.spawn()`; logs under `/run/netlab`. Used for `ra.py` (4.5), `xfer.py` (4.6), `tcpsvc.py` / `udpsvc.py` (module 6, 7.1), `mcast.py` (7.2-7.4), `disco.py` (7.5), the VPN peers (12), and module 14's `dhcpd.py`, `dnsd.py`, `lldp.py`, `ntpd.py`, `pppoe.py` (each a server/peer the lab runs); hostapd, wpa_supplicant still to come |
| A TCP service configured by a file and reloaded on `SIGHUP` | 6.6, later break/fix labs | **Done** as `start_service()` in `checks.py` (runs `tcpsvc.py serve`) |
| One-shot TCP and UDP probes with a fixed vocabulary of outcomes | 8, 10 onward | **Done**: `tcp_probe()` / `udp_probe()` in `checks.py`, running `probe.py`, which the learner uses too. `start_service()` gained `greet=` so that a service can say which node it is |
| Reading and flushing the conntrack table without conntrack-tools | 8.3, 8.6 | **Done** as `ct.py list` / `ct.py flush` (ctnetlink over a raw netlink socket) |
| `selftest` status for a C lab without a reference program | 6.3 | **Done**: "no reference solution", topology built, checks not run; does not fail the run |
| Per-lab environment gate (`NEEDS = ["kmod:mac80211_hwsim", "pkg:hostapd"]`) | 9, 13, 15 | `up` refuses with a clear message; `selftest` reports "skipped", not "fail" |
| Fault planting with a per-run random choice stored in `net.data` | every break/fix lab | **Done** as `net.choose(key, options)`. So a break/fix lab is not the same puzzle twice |
| A site behind a provider's core that has no route to the site's LAN | 11, 12 | **Done** as `net.site(router, host, lan, wan)`; several sites share one `core` |
| Looking inside encapsulated traffic in a check | 11, 12 | **Done**: `inner_packet()` and `inner_frame()` in `checks.py` turn decapsulated bytes into something `ipv4()`, `icmp()`, `udp()` and `tcp()` accept |
| WireGuard without wireguard-tools | 12 | **Done** as `wg.py` (generic netlink, Curve25519 in Python) and `wg()`, `wg_keypair()`, `wg_show()` in `checks.py`, which use `wg(8)` when it is installed |
| A per-node `/etc` file (resolv.conf) | 12.4 | **Done** as `Node.etc(name, text)`: writes `/etc/netns/<node>/<name>` on the host; `netlab down` removes the directory |
| A resolver and a lookup client | 12.4 | **Done** as `dns.py serve` / `dns.py query` (A records only) |
| A service that tells the client which address it sees, over IPv4 and IPv6 | 12.4 | **Done**: `tcpsvc.py` takes a `greeting` with `{peer}` and binds IPv6 when `bind` contains a colon; `probe.py` accepts IPv6 hosts |
| `capture()` filters and a pcap fixture loader | 13, 15 | Some labs ship a capture file to analyse instead of live traffic. Module 6 did not need it; it got `udp()`, `tcp()` and `igmp()` frame parsers instead |
| WiFi nodes: create hwsim radios and move each phy into a namespace | 13, 16 | `iw phy <phy> set netns name <ns>`; teardown must unload or reclaim radios |
| Staged labs: start a lab from the solved state of the previous one | 16 | Runs the earlier stages' `solve.sh` in order during `up` |
| `netlab doctor`: report missing packages and kernel modules for all labs | all | Replaces guessing from a failed `up` |

The runner stays standard-library Python. Learner C may link small system
libraries where the kernel interface is impractical without them (see open
decisions).

## Module 4: IPv4 and IPv6

| Lab | Type | Content |
|---|---|---|
| 4.1 Addresses, prefixes and the on-link decision | O K | Subnet arithmetic, connected routes, broadcast address, `ip route get`; predict then verify for a set of destinations |
| 4.2 ICMP and writing ping | C | `miniping`: raw ICMP socket, checksum, id/seq matching, RTT. Covers unreachable and redirect messages |
| 4.3 TTL and writing traceroute | C | `minitrace` across a chain of routers: TTL-limited probes, parsing the quoted header in ICMP time-exceeded |
| 4.4 Fragmentation and path MTU | O K | A narrow link mid-path; DF, "fragmentation needed", the PMTU cache, fragments in a capture, why fragments are a security problem |
| 4.5 IPv6 addressing and SLAAC | O K | Link-local, EUI-64 vs stable-privacy, router advertisements (from a runner-provided RA sender), DAD, extension headers |
| 4.6 Break/fix: it pings but large transfers hang | B | PMTU black hole plus one addressing fault. The black hole is a layer-2 circuit (a bridge namespace) with a smaller MTU than the routers at its ends, so nothing can send ICMP |

## Module 5: Routing

| Lab | Type | Content |
|---|---|---|
| 5.1 Forwarding and static routes | K | Three routers; `ip_forward`, return paths, why one-way routing looks like packet loss |
| 5.2 Longest-prefix match and the routing tables | O K | `local` / `main` / `default` tables, route types (unicast, local, blackhole, unreachable), metrics, the FIB trie in outline |
| 5.3 Policy routing | K | `ip rule`, multiple tables, source-based routing across two uplinks, `fwmark` |
| 5.4 Reverse-path filtering and source address selection | O B | Asymmetric paths dropped by `rp_filter`; martians; which source address the kernel picks and why |
| 5.5 Talking to the routing table over netlink | C | `rtnl dump` and `rtnl add` (one program): `RTM_GETROUTE` dump, attribute parsing, `RTM_NEWROUTE` with ACK handling. First real netlink code |
| 5.6 ECMP and failover | K | Multipath routes, hash policy, what happens when a next hop dies. OSPF and BGP are explained as concepts only |

## Module 6: Transport

| Lab | Type | Content |
|---|---|---|
| 6.1 UDP by hand | C | `udpcraft`: build IP+UDP on a raw socket, pseudo-header checksum; port unreachable; `IP_HDRINCL` |
| 6.2 TCP handshake and state machine | O | SYN/SYN-ACK/ACK, options (MSS, window scale, SACK, timestamps), FIN vs RST, states in `ss`, TIME_WAIT |
| 6.3 Writing a SYN scanner | C | `synscan`: raw SYNs, classify open/closed/filtered, why the kernel sends an RST behind your back |
| 6.4 Reliability and flow control | O K | `tc netem` loss and delay; retransmission, duplicate ACKs, window updates, zero window; reading sequence numbers in a capture |
| 6.5 The sockets API in depth | C | `echod` with `epoll`: backlog and the SYN queue, `SO_REUSEADDR` / `SO_REUSEPORT`, `SO_BINDTODEVICE`, non-blocking connect, partial writes |
| 6.6 Break/fix: the service is up but clients cannot connect | B | Wrong bind address, full backlog, MSS/MTU mismatch |

As built: 6.3 ships a program frame (argument parsing and output format) and
no reference solution, so its checks have not been run against a passing
program; the lesson covers the protocol behaviour and the defender's view.
6.5's test clients are `lib/netlab/echotest.py`. 6.6's three faults are dealt
to the three servers at random; the MSS fault is a route `advmss` above the
interface MTU.

## Module 7: Unicast, broadcast, multicast

| Lab | Type | Content |
|---|---|---|
| 7.1 Broadcast | O C | Limited vs directed broadcast, `SO_BROADCAST`, why routers do not forward it; a small discovery sender/listener |
| 7.2 IP multicast and IGMP | C | `mcsend` / `mcrecv`: group membership, IP-to-MAC group mapping, TTL scope, IGMP reports and leaves on the wire; MLD for IPv6 |
| 7.3 IGMP snooping and the bridge multicast table | K O | Flooded vs pruned multicast, the querier, `bridge mdb`, why multicast breaks on a snooping switch with no querier |
| 7.4 Multicast routing | C | `minimroute`: `MRT_INIT`, virtual interfaces and a static forwarding entry; PIM explained as a concept |
| 7.5 Service discovery: mDNS and SSDP | C | `mdnsq`: query and parse responses from simulated devices; what these protocols leak about an embedded device |

As built (the module's directory is `07-cast`): 7.1 is one program, `bfind`,
plus a configuration task (`bc_forwarding` on a router). 7.3 starts from a
planted fault: `mcast_flood off` on every port and no querier. 7.4 installs
(S,G) entries on demand from `IGMPMSG_NOCACHE` upcalls rather than one static
entry. 7.5 includes a device that answers with ten malformed DNS messages,
which the parser has to survive. MLD is described in 7.2 but has no task.

## Module 8: Netfilter and NAT

| Lab | Type | Content |
|---|---|---|
| 8.1 Hooks and the packet path | O | The five hooks, priorities, where routing decisions fall between them; `nft` tracing to follow one packet |
| 8.2 A stateful firewall | K | nftables tables/chains/rules/sets, conntrack states, default-drop policy without locking yourself out |
| 8.3 NAT | K O | Masquerade, DNAT port forwarding, hairpin NAT; the conntrack tuple table; what NAT breaks |
| 8.4 Filtering on a bridge | K O | The bridge family, `br_netfilter` and the surprise of IP rules applying to bridged frames |
| 8.5 Packets in userspace | C | `nfq`: an NFQUEUE program that inspects and rewrites packets, verdicts, checksum fix-up |
| 8.6 Break/fix: firewall and NAT faults | B | Missing return-path rule, rule order, DNAT without forwarding, stale conntrack entry |

`iptables` is covered by reading and translating rules, since most firmware
still ships it; the labs are written in nftables.

As built (the module's directory is `08-netfilter`): 8.1 has three checked
tasks, one rule each in input, output and forward, next to a table of
counters at all five hooks. 8.2 has no NAT, so that the firewall is the
only thing between inside and outside. 8.4 is built on `br_netfilter`: the
lab starts with bridged traffic dropped by a router's forward chain, and
the stateful filter between ports is written in that chain. The bridge
family is explained and offered as the alternative, but the reference
solution does not use it, because the WSL kernel has no
`CONFIG_NF_TABLES_BRIDGE`. `build()` runs `modprobe br_netfilter`, the one
thing in the course that changes state outside the lab's namespaces. 8.5
speaks nfnetlink_queue over a raw netlink socket, without
libnetfilter_queue; the skeleton supplies the message helpers. 8.6 plants
four faults at once; the stale conntrack entry belongs to a UDP flow that
was first seen under an earlier ruleset and is kept alive by its sender.

## Module 9: Kernel internals

Runs in the VM only. Take a snapshot first.

| Lab | Type | Content |
|---|---|---|
| 9.1 Following a packet through the stack | O | Receive and transmit paths by function name, using ftrace/bpftrace and the `kfree_skb` drop tracepoint |
| 9.2 `sk_buff` and `net_device` | O | head/data/tail/end, headroom, clones vs copies, shared info and frags; `net_device_ops`; read with a provided tracing script |
| 9.3 Netlink in depth | C | `linkmon`: subscribe to `RTNLGRP_LINK`, nested attributes, generic netlink family lookup; ethtool over ioctl and netlink |
| 9.4 Queueing disciplines | K O | `pfifo_fast`, `fq_codel`, `tbf`, `htb`, `netem`; where the qdisc sits; BQL and driver queues |
| 9.5 A toy network driver | C | `toynet.ko`: register a `net_device`, `ndo_start_xmit`, stats, a NAPI poll loop; load it and pass traffic |
| 9.6 XDP and eBPF | C | A drop-and-count XDP program with a map, loaded with libbpf; XDP vs tc hook vs netfilter; AF_XDP in outline |

## Module 10: Virtual devices

| Lab | Type | Content |
|---|---|---|
| 10.1 TUN | C | `tunecho`: open `/dev/net/tun`, `TUNSETIFF`, answer pings in userspace. The basis of every userspace VPN |
| 10.2 TAP | C | `taphost`: a userspace "host" on a bridge that answers ARP and ping; TUN vs TAP in detail |
| 10.3 macvlan and ipvlan | K O | Modes (bridge, private, vepa, passthru; l2, l3), why the parent cannot talk to its children |
| 10.4 Bonding | K | active-backup and 802.3ad/LACP, link monitoring, failover under a running ping |
| 10.5 VRF and dummy interfaces | K | Separate routing domains on one box, overlapping addresses, binding a socket to a VRF |

As built (the module's directory is `10-virtual`): in 10.1 and 10.2 the
program only creates the device; bringing it up, routing to it or
enslaving it to the bridge is done by the learner by hand and by the
check itself. 10.3 has the learner create four namespaces (c1 to c4),
which the lab registers with `net.adopt()`, and includes the macvlan shim
that lets the host reach its own children. 10.4 is two topologies in one
lab: active-backup through a bridge, and 802.3ad over two direct links,
since LACP does not pass a bridge. 10.5 ends with r1's own unbound
listener and `tcp_l3mdev_accept`.

## Module 11: Tunnels and overlays

| Lab | Type | Content |
|---|---|---|
| 11.1 IPIP and GRE | K O | A tunnel across a routed underlay; encapsulation overhead byte by byte; keys and checksums |
| 11.2 Layer 2 over layer 3 with GRETAP | K | Bridge two LANs across the underlay; what that does to broadcast domains |
| 11.3 VXLAN | K O | VNI, the VXLAN FDB, unicast flood lists vs multicast, learning; underlay vs overlay addressing |
| 11.4 Writing a VXLAN endpoint | C | `minivxlan`: TAP on one side, UDP 4789 on the other, interoperating with the kernel's VXLAN device |
| 11.5 Geneve and L2TPv3 | K O | Short lab: same idea, different headers; when each is used |
| 11.6 Break/fix: tunnel MTU | B | PMTU black hole inside a tunnel, MSS clamping, a recursive route that sends the tunnel through itself |

As built (the module's directory is `11-tunnels`): in every lab but 11.4
the underlay is a core router that knows only the sites' public networks
(`net.site()` in 11.1, 11.5 and 11.6; built from `net.link()` in the two
layer-2 labs, 11.2 and 11.3, whose routers bridge instead of route).
11.4's `minivxlan` runs against the kernel's VXLAN device
and has to reject datagrams from a third machine on the underlay. 11.5's
tasks are Geneve only: L2TPv3 is explained and asked about, but nothing is
built with it, because the WSL kernel has no L2TP support and a task that
cannot be validated was not added.

## Module 12: VPNs

| Lab | Type | Content |
|---|---|---|
| 12.1 WireGuard | K O | Keys, peers, cryptokey routing with `AllowedIPs`, roaming, site-to-site |
| 12.2 Writing a toy VPN | C | `minivpn`: TUN plus authenticated encryption over UDP, replay window, rekeying explained. Also the model OpenVPN uses |
| 12.3 IPsec by hand | K O | `ip xfrm` state and policy, ESP tunnel vs transport mode, SPIs; IKE explained, not configured |
| 12.4 Split tunnelling and leaks | K B | Full vs split tunnel using policy routing and fwmarks, DNS and IPv6 leaks, a kill switch |
| 12.5 Break/fix: VPN faults | B | `AllowedIPs` overlap, endpoint routed into the tunnel, MTU, asymmetric keys |

As built (the module's directory is `12-vpn`): 12.1 includes a roaming
client with two uplinks. 12.2's cipher is ChaCha20-Poly1305 in a header the
lab supplies (`chapoly.h`, checked against the RFC 8439 test vector at
start-up), so the lab needs no library; the other end is an independent
implementation in Python (`vpnpeer.py`), which also sends the forged,
replayed and truncated datagrams the check uses. 12.3 has no IKE daemon;
SPIs are chosen per run, and the check replays a recorded ESP packet, which
only a `replay-window` on the SAs stops. 12.4 starts from a working split
tunnel and is solved the way `wg-quick` does it (fwmark, a routing table of
its own, `suppress_prefixlength`), with an nftables kill switch; the check
takes wg0 down and puts the learner's routes back. 12.5 is hub-and-spoke
with four faults dealt at random, behind a core that drops IP fragments.

## Module 13: WiFi (802.11)

Runs in the VM only, on simulated radios (`mac80211_hwsim`). An optional
appendix covers repeating the capture labs with a real USB adapter.

| Lab | Type | Content |
|---|---|---|
| 13.1 Radios, channels and monitor mode | O K | PHY vs interface, interface types, monitor vs promiscuous, radiotap headers |
| 13.2 802.11 frames | O | Frame control, type/subtype, the To-DS/From-DS bits and the meaning of each of the 3 or 4 addresses, sequence control |
| 13.3 Parsing beacons | C | `beacons`: radiotap, management header, fixed fields and information elements (SSID, rates, RSN) |
| 13.4 Joining a network | O K | Probe, authentication, association against an open hostapd AP; the state machine; control frames |
| 13.5 WPA2 and the 4-way handshake | O K | PMK/PTK/GTK, EAPOL frames, what a capture does and does not let an attacker do; WPA3-SAE in outline |
| 13.6 Management frame protection | O K | Send a deauthentication frame at a client with and without 802.11w, on the simulated radios |
| 13.7 nl80211 | C | `wscan`: trigger a scan and parse results over generic netlink; cfg80211, mac80211 and FullMAC vs SoftMAC drivers |
| 13.8 Bridging WiFi | K B | AP-side bridging, why a client cannot simply be bridged, 4-address mode / WDS |

## Module 14: Support protocols

All written and passing `selftest` both ways (14.5 is question-only, so it
passes unsolved, like 0.2/0.3). As-built program names in the right column.

| Lab | Type | Content |
|---|---|---|
| 14.1 DHCP | O C | The four-message exchange, options, relay; `minidhcp` obtains a lease and applies it with `SIOCSIFADDR`/`SIOCSIFNETMASK`/`SIOCADDRT`. A rogue server and a relay are on the lab LAN. Helper `dhcpd.py` (server, relay, client) |
| 14.2 DNS | O C | Wire format (parser reused from 7.5), recursion vs iteration; `dnsq SERVER NAME` and `dnsq -i ROOT NAME` (resolve from the root, following referrals and CNAMEs), the retry over TCP after a truncated answer, and a forger on the gateway whose answers each fail one test a client must make. Helper `dnsd.py` (authoritative, recursive, forge). Kept 12.4's `dns.py` separate |
| 14.3 LLDP | C | `minilldp`: `AF_PACKET`, `PACKET_ADD_MEMBERSHIP` for 01:80:c2:00:00:0e, TLV send/parse, a neighbour table; malformed frames from a peer. Helper `lldp.py` |
| 14.4 NTP | C | `sntp`: the 48-byte packet, four timestamps, offset and delay; rejects wrong-origin/wrong-mode/short/unsync/KoD. Helper `ntpd.py` keeps a user-space clock offset (the clock is not per-namespace). Uses `netem` on the router for realistic, asymmetric delay |
| 14.5 PPPoE | O | Discovery and session stages, LCP/PAP/IPCP, cleartext PAP password, the 8-byte overhead and MTU 1492. Question-only (no C): both ends are `pppoe.py`, speaking over `AF_PACKET`, so that the lab needs neither pppd nor a PPPoE server installed. The lesson describes the kernel's own path (`AF_PPPOX`, `/dev/ppp`); a later version could have the learner bring up a real `ppp0` against the same concentrator |

## Module 15: Embedded devices

| Lab | Type | Content |
|---|---|---|
| 15.1 Switch chips and DSA | O K | CPU port, per-port netdevs, tag formats; how a bridge maps onto a switch ASIC |
| 15.2 Fast paths and hardware offload | K O | nftables flowtables as a software fast path; what bypasses the stack and why captures go blind |
| 15.3 A router's network stack: OpenWrt | O K | netifd, UCI, ubus, the standard `br-lan` / WAN layout, how config becomes kernel state |
| 15.4 Networking in the bootloader | O C | U-Boot's stack, BOOTP/TFTP recovery, netconsole; `tftpc` client |
| 15.5 Recognising network code in a binary | O | Stripped binaries built from this repo's own programs: identify socket families, ioctl numbers, sockopts, netlink message types and struct layouts |
| 15.6 Reading the network out of a firmware image | O | Given an extracted root filesystem, reconstruct the interfaces, bridges, VLANs, firewall and services |

## Module 16: Capstone

One router built in stages; each stage starts from the solved state of the one
before, so it can be done over several sittings.

| Lab | Type | Content |
|---|---|---|
| 16.1 WAN, LAN and routing | K | Addressing plan, forwarding, default route |
| 16.2 Switch and VLANs | K | VLAN-aware bridge with a LAN, a guest and a management VLAN |
| 16.3 DHCP and DNS | K | Per-VLAN address pools and a local resolver |
| 16.4 Firewall and NAT | K | Default-drop policy, masquerade, a port forward, guest isolation |
| 16.5 WiFi access point | K | Two SSIDs bridged into the LAN and guest VLANs (VM only) |
| 16.6 Site-to-site VPN | K | A second site reached through a tunnel, with correct MTU |
| 16.7 Break/fix gauntlet | B | A set of faults drawn at random across every layer, one at a time, against the finished router |

Checks are cumulative: stage N re-verifies stages 1 to N-1.

## Open decisions

1. **Libraries in learner C.** Two labs are impractical against the bare
   kernel interface: XDP (libbpf and clang) and optionally nl80211 (libnl).
   Proposed: allow these two, keep everything else libc only. NFQUEUE and
   the toy VPN's cipher were on this list and turned out not to need a
   library: lab 8.5 uses raw netlink, and lab 12.2 ships its cipher as a
   header.
2. **Lab 15.1.** There is no switch chip in a VM. The kernel's `dsa_loop` mock
   driver may give real DSA ports to work with; if it does not, the lab falls
   back to decoding tagged frames from capture files. To be settled by trying it
   on the VM.
3. **Lab 15.3.** Running real OpenWrt needs QEMU inside the VM (nested
   virtualisation) or an OpenWrt root filesystem run in a namespace. The second
   is lighter but less faithful.
4. **Dynamic routing.** Currently concepts only. A single optional FRR/OSPF lab
   in module 5 would cost one package and about one lab's work.
5. **Real WiFi hardware.** Whether to write the optional appendix for a USB
   adapter passed through to the VM.

## Testing

- Modules 4-8, 10-12 and 14 can be validated in WSL as well as the VM.
- Modules 9, 13, 15 and stage 16.5 are validated in the VM only.
- WSL lacks tcpdump, ethtool, strace and conntrack, so lesson walkthrough
  steps that use them are only exercised when the learner runs them.
  Installing those packages in WSL would close that gap.
- The WSL kernel has no nftables bridge family (`nft add table bridge`
  fails), so lab 8.4's bridge-family alternative is untested there.
- WSL has no `wg` either: there the module 12 checks and reference solutions
  run on `wg.py`, so `wg(8)` itself, and every `wg` command in the lessons,
  is exercised only in the VM. The WSL kernel also has no L2TP, which is why
  lab 11.5 builds nothing with it.

## Later

Bluetooth/BLE and cellular, as separate tracks after module 16.
