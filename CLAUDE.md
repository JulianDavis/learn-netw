# learn-netw

A lab-based networking course for one learner: a professional C developer and
reverse engineer, self-taught, learning low-level Linux and embedded networking.
README.md has the outline and usage.

## Environment

- The repo is edited on Windows but runs only on Linux. The learner runs labs in
  a Debian 13 VMware VM, as root, via `./netlab`. Nothing network-related runs on
  Windows itself; if a lab was not run on Linux, say so instead of claiming it
  was tested.
- `sudo ./netlab selftest [lab]` builds each lab, applies its reference solution
  and runs its checks. `selftest --unsolved` runs the checks against untouched
  labs and skeletons; every lab with tasks should fail there. Run both after
  changing a lab or the runner.
- From the Windows host the selftest can be run in the WSL2 Debian distro, as
  root, straight from the checkout under `/mnt/c/...`:
  `wsl.exe -d Debian -u root -- sh <script>` (put the commands in a script file;
  `$variables` in an inline command do not survive the trip through wsl.exe).
  WSL has no tcpdump, ethtool, strace, conntrack or `wg` installed, and its
  kernel has no nftables bridge family and no L2TP, so it validates checks,
  not the learner-facing steps in lessons (do not put those tools in a lab's
  `REQUIRES` unless its checks need them). The learner works in the VM, not in
  WSL.
- Tool output differs between iproute2 versions. Known: `ip -j neigh` prints
  states uppercase (`Node.neigh()` lowercases them), and iproute2 6.1 prints a
  bridge's own ID in the root ID field of `ip -d link show br0`; read
  `/sys/class/net/<br>/bridge/root_id` instead.
- Runner code is Python standard library only. Do not add dependencies.
- When generating C or shell files from a script, write the generator with a
  file-writing tool, not a shell heredoc: a `\n` inside a C string literal
  comes out of a heredoc-fed Python script as a real newline.

## Writing labs

A lab is `labs/<NN-module>/<NN-name>/` containing:

- `lab.py`: `TITLE`, optional `REQUIRES` (tool names), `build(net)`,
  `checks(net, c)`, optional `show(net)`. API is in `lib/netlab/core.py`
  (`Net`, `Node`) and `lib/netlab/checks.py` (`Checker`, `ping`, `capture`,
  `inject`, `running`, `wait_for`, `start_service`, `tcp_probe`,
  `udp_probe`, and the `ipv4()` /
  `icmp()` / `udp()` / `tcp()` / `igmp()` frame parsers;
  `inner_packet()` and `inner_frame()` make decapsulated bytes parseable
  by them; `wg()`, `wg_keypair()` and `wg_show()` drive WireGuard through
  `wg(8)` or, where that is missing, `wg.py`).
  Routed topologies: `net.router()` (a node with forwarding on),
  `net.chain()`, `net.autoroute()` (static routes for everything built so
  far), `net.site()` (host -- router -- a core that has no route to the
  site's LAN: the underlay of the tunnel and VPN labs).
  `net.choose(key, options)` makes a per-run random choice and keeps it
  in `net.data`, for planted faults and randomised parameters.
  `node.spawn()` starts a daemon that `netlab down` kills. The helpers in
  `lib/netlab/` run that way: `ra.py` (router advertisements), `xfer.py` (a
  TCP transfer service), `tcpsvc.py` (a TCP service configured by a file,
  with echo/close/reset/hold modes, that reloads on SIGHUP, and its test
  client; start the service with `start_service()`), `udpsvc.py` (UDP echo and discovery
  responders), `echotest.py` (test clients for an echo server), `mcast.py`
  (multicast sender and receiver), `disco.py` (mDNS responders, including one
  that sends malformed answers, and SSDP devices), `vpnpeer.py` (the other
  end of lab 12.2's toy VPN and the tester that forges and replays
  datagrams), and the module 14 servers: `dhcpd.py` (a DHCP server, a
  relay agent and a client, with a `faults` list that makes the server
  send replies a client must reject), `dnsd.py` (an authoritative server,
  a recursive resolver, and `forge`, an on-path answer forger -- separate
  from 12.4's `dns.py`, which stays), `lldp.py` (an LLDP station, and the
  TLV builders/parsers the checks use), `ntpd.py` (NTP servers that keep a
  user-space clock offset and can misbehave per `mode`, since the clock is
  not per-namespace) and `pppoe.py` (a software access concentrator and
  client, both ends of lab 14.5).
  Four more are tools that lessons hand to the learner as well: `probe.py`
  (one TCP connection or UDP datagram, IPv4 or IPv6, reporting open /
  refused / unreachable / timeout or the reply; `tcp_probe()` and
  `udp_probe()` run it), `ct.py` (`list` and `flush` for the conntrack
  table, for systems without conntrack-tools), `dns.py` (`serve`: a resolver
  for a few A records; `query`: one lookup, saying which server answered)
  and `wg.py` (`genkey`, `pubkey`, `set`, `show DEV [dump]` over generic
  netlink, for systems without wireguard-tools).
  `start_service(node, name, greet=...)` sets the greeting, so that a check
  can tell which node answered; `greeting="you are {peer}"` makes the
  service tell each client the address it sees, and a `bind` with a colon
  in it listens on IPv6.
  `node.routes()` / `node.route_get()` read routes as JSON.
- `net.node()` sets `rp_filter` to 0 in every namespace so that labs do not
  depend on the distribution's default; a lab that wants the filter sets it.
- `lesson.md` with sections in this order: Why this matters / Concepts /
  In the kernel and in C / Lab / Review questions / Going deeper.
- For C exercises: `Makefile` containing `include ../../common.mk`, a skeleton
  `<prog>.c` that compiles and exits non-zero until the TODOs are done, and the
  full program at `solutions/<module>/<lab>/<prog>.c`.
- For configuration labs: `solutions/<module>/<lab>/solve.sh`.

Rules:

- Everything a lab creates must live in namespaces made through `net.node()` /
  `net.lan()` (or registered with `net.adopt()`), so `netlab down` cleans up.
  Two exceptions: lab 8.4's `build()` loads the `br_netfilter` module, which
  stays loaded; and `node.etc(name, text)` writes `/etc/netns/<node>/<name>`
  on the host (how lab 12.4 gives a node its own `resolv.conf`), which
  `netlab down` removes.
- Checks verify outcomes on the live network (kernel state, captured frames,
  program output), not the commands the learner typed.
- Every lab must pass `netlab selftest`. The one exception is lab 6.3
  (`synscan`), which ships a program frame and no reference solution:
  `selftest` reports "no reference solution" for a C lab whose program is
  missing from `solutions/`, and `selftest --unsolved` must still fail it.
  The learner writes that program; do not add a reference for it.
- Lessons explain from first principles without assuming a CS degree, but do not
  simplify the C or systems content: name the structs, syscalls, constants and
  kernel functions, and say what the thing looks like in a disassembler.
- State only kernel behaviour you have verified or are sure of.
- Every tcpdump command a lesson or a `show()` hint gives for watching
  traffic live carries `-l` (`tcpdump -l -i eth0 -n -e`, `tcpdump -lni eth0`).
  In the learner's VM, tcpdump inside `netlab sh` printed nothing until
  Ctrl-C without it: AppArmor's tcpdump profile refused `fstat()` on a
  terminal opened outside the mount namespace that `ip netns exec` creates
  ("disconnected path"), so stdio block-buffered. `netlab sh` now runs its
  command through `lib/netlab/ttyexec.py`, which reopens the terminal inside
  the namespace; keep that when changing `cmd_sh`. Lesson 0.2 explains both.

## Scope

Modules 0-16 as listed in README.md; 0-8, 10-12 and 14 are written. `docs/PLAN.md` lists the
labs still to write, the runner changes they need, and the build order.
Bluetooth/BLE and cellular are deferred until those are done.
