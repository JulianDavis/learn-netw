# 3.4 Break/fix: three hosts that cannot reach the server

## Why this matters

This is the job. A box that "can't reach the server" lands on your desk with no
hint of why, and the cause is usually one small thing at layer 2 or in the
neighbour table. This lab gives you three broken clients and one working
server. Nobody tells you what is wrong. You find it with a method, fix it, and
`netlab check` confirms the fix is real rather than papered over. There are no
spoilers in this lesson — the answer key lives in the solution, to be read only
after you have worked it out.

## The method

Work *down* the stack from the application until something is wrong, then stop.
For a "can't reach a host on my own subnet" problem the chain is short and every
link is observable.

**1. Is it even an ARP/L2 problem?** Can the client reach *anything*? Is the
link up (`ip link show dev eth0` — look for `state UP` and the `LOWER_UP`
flag)? A down link is not an ARP problem.

**2. Where does the kernel think the destination is?**

```
ip route get <server-ip>
```

This prints the actual forwarding decision: the outgoing interface and, if the
destination is treated as on-link, no `via` (the next hop is the destination
itself); if off-link, a `via <gateway>`. If a host you believe is on your
subnet shows a `via`, or shows `unreachable`, the problem is addressing/routing,
not ARP — the kernel is trying to resolve the wrong thing. Compare the
interface's address and prefix (`ip -j addr show dev eth0`) against where the
server actually is.

**3. Is there a neighbour entry, and in what state?**

```
ip neigh show dev eth0
ip -s neigh show                 # with stats
```

Map what you see to section 3.1's state table:

- no entry, and one never forms when you try → the request is not being
  answered, or not being sent.
- stuck `INCOMPLETE` / goes `FAILED` → requests go out, nothing comes back.
- `REACHABLE`/`STALE` but traffic still fails → the entry may be *present but
  wrong*; check the `lladdr` against the server's real MAC, and check whether it
  is `PERMANENT` (a pinned entry the kernel will never correct on its own).

**4. Does the request leave, and does a reply come back?** Put tcpdump on both
ends at once:

```
# on the client
tcpdump -l -i eth0 -n -e arp
# on the server
tcpdump -l -i eth0 -n -e arp
```

Four outcomes, four conclusions:

| Client sends request? | Server sees it? | Server replies? | Client sees reply? | Points at |
|---|---|---|---|---|
| no | — | — | — | client won't ARP (device flag) or isn't trying to (wrong next hop) |
| yes | no | — | — | L2 path broken (not this lab's segment) |
| yes | yes | no | — | server declines to answer (not this lab) |
| yes | yes | yes | no | reply lost, or client ignores it (rare) |

If the client never emits a request for the server at all, either the device
will not do ARP, or the kernel decided the next hop is something *other* than
the server — go back to step 2.

**5. Counters.** `ip -s link show dev eth0` and
`ip -s neigh` show drops and probe failures that confirm which of the above you
are in.

## Symptom → cause, for layer-2/ARP failures generally

| Symptom | Usual cause |
|---|---|
| `ip route get` shows `via` for an on-subnet host, or `unreachable` | wrong address/prefix on the interface; destination is off-link |
| entry sticks at `INCOMPLETE`, then `FAILED` | requests unanswered: wrong subnet, target down, or a segment/VLAN split |
| no request ever sent; pinging gives "Network is unreachable" | no route/next hop, or interface down |
| no request ever sent; link and route look fine | ARP disabled on the device (the `NOARP` flag) |
| entry is `REACHABLE`/`PERMANENT` but traffic fails | wrong `lladdr`; a pinned static entry that no longer matches reality |
| works intermittently / to the wrong box on a multi-homed host | ARP flux (`arp_ignore`/`arp_announce`) — see 3.3 |

## Lab

```
            sw1 (bridge)
      +--------+--------+--------+
      |        |        |        |
    h1       h2       h3       h4
  server    client   client   client
  10.3.4.1/24
```

`netlab up 3.4` brings up a server (h1) and three clients. **Each client has
exactly one thing wrong, and the three faults are different.** None of them can
reach the server, and the server cannot reach them.

For each client:

1. Open a shell (`netlab sh h2`, etc.).
2. Apply the method above until you can name the fault in one sentence.
3. Fix it — properly. Do not add a static entry to mask a wrong address, and do
   not disable something to route around it; make the configuration correct.
4. Confirm the client can ping `10.3.4.1` and that `10.3.4.1` can ping it back.

The server h1 is configured correctly — do not change it.

Then run `netlab check`.

## Review questions

<details><summary>You add a static ARP entry for the server and the client can now ping it. Is the problem solved?</summary>

Only if the actual fault was a bad dynamic resolution. If the real fault was,
say, a wrong subnet mask, a static entry papers over it — the symptom goes away
but the misconfiguration remains and will bite other destinations. Fix the
cause, not the symptom. (This is why `netlab check` inspects the configuration,
not just reachability.)
</details>

<details><summary>`ip route get 10.3.4.1` on a client prints "via 10.3.4.254 dev eth0". The server is on the same wire. What is wrong?</summary>

The client does not believe the server is on-link, so it is trying to send via
a gateway instead of ARPing for the server directly. That means the interface's
address/prefix is wrong (the server falls outside the client's subnet). Fix the
prefix; the `via` disappears.
</details>

<details><summary>An entry shows REACHABLE with a lladdr, yet pings fail and the server never sees them. How can a "good" entry be the problem?</summary>

The lladdr is wrong — frames are being sent to a MAC nobody answers to. If the
entry is `PERMANENT`, the kernel will never correct it from ARP; you must delete
or replace it. A plausible-looking neighbour entry is not a correct one.
</details>

## Going deeper

- `man 8 ip-route` (`ip route get`), `man 8 ip-neighbour`, `man 8 ip-link`
- revisit 3.1's state table and 3.3's sysctls
