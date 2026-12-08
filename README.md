# learn-netw

A hands-on course in low-level networking on Linux and embedded devices, for
someone who already knows C and reverse engineering. You build small virtual
networks, write C against them, and a checker tells you whether you got it right.

## How it works

Each lab is a directory under `labs/` with:

- `lesson.md`: the concept, the wire format, how Linux implements it, and what
  it looks like in C and in a disassembler. Ends with review questions.
- a network that `netlab up` builds from Linux network namespaces (each "host",
  "switch" and "router" is a namespace on one kernel)
- tasks: predict-then-observe with tcpdump, configure something, write a C
  program, or diagnose a broken network
- checks that `netlab check` runs against the live network

Reference answers live in `solutions/`, mirrored by lab id. Look when stuck.

## Setup

The labs need a real Linux kernel and root. The course is developed against a
Debian 13 VM.

```sh
sudo apt install build-essential iproute2 iputils-ping tcpdump tshark ethtool python3 procps less strace nftables conntrack wireguard-tools
chmod +x netlab
sudo ln -s "$PWD/netlab" /usr/local/bin/netlab     # optional, lets you type `netlab` anywhere
```

There are no Python dependencies beyond the standard library (3.11 or newer).

## Using it

```sh
netlab list            # all labs and your progress
netlab next            # start the first lab you have not finished
netlab up 2.1          # start a specific lab (tears down the running one)
netlab lesson          # read the running lab's lesson (or open lesson.md in an editor)
netlab sh h1           # shell inside node h1
netlab sh h1 ip addr   # or run one command there
netlab check           # verify your work; asks questions where a lab has them
netlab down            # tear the lab down
```

`netlab` re-runs itself under `sudo` when it needs root. Everything it creates
lives in namespaces, so `netlab down` leaves the VM's own networking untouched.
Progress is stored in `.netlab/progress.json`; `netlab reset <lab|all>` clears it.

For labs with C exercises, edit the `.c` file in the lab directory. Run `make`
there to build while you iterate; `netlab check` rebuilds it for you.

`netlab check --solution` runs the checks against the reference C program, and
`netlab selftest` runs every lab end to end against its reference solution.

Lab 6.3 (`synscan`) has no reference program: its skeleton only parses
arguments and prints results, and `selftest` reports "no reference solution"
for it. Once your own `synscan.c` passes `netlab check`, copy it to
`solutions/06-transport/03-synscan/` and `selftest` covers that lab too.

## Course outline

| # | Module | Status |
|---|---|---|
| 0 | Toolbelt: namespaces, veth, tcpdump, reading frames in hex | written |
| 1 | Ethernet: frames, MAC addresses, AF_PACKET, promiscuous mode, offloads, VLAN tags | written |
| 2 | Switching and bridging: learning, flooding, FDB, Linux bridge, VLAN-aware bridging, STP | written |
| 3 | ARP and neighbours: ARP, neighbour table, proxy and gratuitous ARP, spoofing, NDP | written |
| 4 | IPv4 and IPv6: headers, subnetting, fragmentation, ICMP, path MTU, SLAAC | written |
| 5 | Routing: longest-prefix match, tables, policy routing, forwarding, rp_filter, netlink, ECMP | written |
| 6 | Transport: UDP, TCP state machine and windows, sockets API in depth | written |
| 7 | Unicast, broadcast, multicast: IGMP/MLD, snooping, multicast routing, mDNS/SSDP | written |
| 8 | Netfilter and NAT: hooks, nftables, conntrack, the packet path through the kernel | written |
| 9 | Kernel internals: sk_buff, net_device, NAPI, qdiscs, netlink, XDP/eBPF | planned |
| 10 | Virtual devices: TUN/TAP, macvlan/ipvlan, bonding, VRF | written |
| 11 | Tunnels and overlays: IPIP, GRE, L2TP, VXLAN, Geneve, MTU | written |
| 12 | VPNs: WireGuard, IPsec, OpenVPN's model, split tunnelling | written |
| 13 | WiFi (802.11): frame types, association, 4-way handshake, monitor mode, nl80211 | planned |
| 14 | Support protocols: DHCP, DNS, LLDP, NTP, PPPoE | written |
| 15 | Embedded devices: switch chips and DSA, offload, OpenWrt, U-Boot, network code in firmware | planned |
| 16 | Capstone: build a home router from scratch, then diagnose a set of broken networks | planned |

Deferred to a later phase: Bluetooth/BLE and cellular.

Out of scope: dynamic routing configuration in depth, datacentre/SDN, vendor
CLIs, application protocols, QoS beyond an introduction.

## Layout

```
netlab               the command
lib/netlab/          runner: topology builder, check helpers, sniffer/injector,
                     and small services labs run inside nodes (ra.py, xfer.py,
                     tcpsvc.py, udpsvc.py, echotest.py, mcast.py, disco.py,
                     vpnpeer.py, dhcpd.py, dnsd.py, lldp.py, ntpd.py,
                     pppoe.py)
                     and tools for the learner (probe.py: one TCP or UDP
                     probe; ct.py: list or flush the conntrack table;
                     dns.py: a small resolver and a lookup client;
                     wg.py: stands in for wg(8) where wireguard-tools
                     is not installed)
labs/<module>/<lab>/ lesson.md, lab.py, and any C skeletons
labs/common.mk       build rules shared by C exercises
solutions/           reference C programs and solve.sh answer keys
```
