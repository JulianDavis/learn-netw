# 0.1 Network namespaces and veth pairs

## Why this matters

Every lab in this course is a network of "machines" that are really network
namespaces on one kernel. Containers, VPN clients, and plenty of embedded
firmware use the same mechanism, so knowing what a namespace is (and is not)
pays off twice: here, and when you find `unshare`/`setns` in a binary.

## Concepts

A **network namespace** is a private copy of the kernel's network state:

- its own interfaces (starting with only a down `lo`)
- its own routing tables and neighbour (ARP) tables
- its own netfilter rules, sockets and port space
- its own `/proc/sys/net` sysctls

It is *not* a VM. There is one kernel, one scheduler, one filesystem. A process
in namespace `red` still sees your files; it just sees a different network.

A **veth pair** is two virtual Ethernet interfaces joined back to back. A frame
transmitted on one end is received on the other, like a patch cable. Put the
two ends in different namespaces and you have cabled two machines together.

An interface belongs to exactly one namespace at a time. Moving a physical NIC
into a namespace makes it vanish from the root namespace until it is moved back
or the namespace is destroyed.

## In the kernel and in C

- A namespace is a `struct net` (`include/net/net_namespace.h`). Every
  `struct net_device` and every socket holds a pointer to the one it lives in.
- Creating one is `unshare(CLONE_NEWNET)` or `clone()` with that flag.
  Joining an existing one is `setns(fd, CLONE_NEWNET)`, where `fd` is an open
  `/proc/<pid>/ns/net`.
- A namespace lives as long as a process is in it **or** something holds that
  file open. `ip netns add red` keeps it alive with no process by bind-mounting
  `/proc/self/ns/net` onto `/run/netns/red`. That file is all a "named"
  namespace is.
- `ip netns exec red CMD` is: open `/run/netns/red`, `setns()`, then `execvp(CMD)`.
- veth is ~1500 lines in `drivers/net/veth.c`. Its transmit function
  (`veth_xmit`) hands the `sk_buff` straight to the peer device's receive path.
  No copy, no queue, no checksum, no hardware filter. Remember that last part;
  it matters in lab 1.3.

In a disassembler, `0x40000000` passed to `unshare`, `clone` or `setns` is
`CLONE_NEWNET`.

## Lab

`netlab up 0.1` creates nothing. You build this by hand, from the root namespace:

```
   namespace red                    namespace blue
 +----------------+               +----------------+
 |  veth-red      |===============|  veth-blue     |
 |  10.0.0.1/24   |   veth pair   |  10.0.0.2/24   |
 +----------------+               +----------------+
```

1. Create namespaces `red` and `blue` (`ip netns add`).
2. Look inside one before touching it: `ip netns exec red ip link`. Note the
   state of `lo`.
3. Create a veth pair named `veth-red` / `veth-blue`
   (`ip link add ... type veth peer name ...`).
4. Move each end into its namespace (`ip link set ... netns ...`).
5. Give them the addresses above and bring them up.
6. From `red`, ping `10.0.0.2`. Then from `red`, ping `10.0.0.1` (its own
   address). If the second ping fails, work out why before reading on.

Useful: `ip -n red addr` is shorthand for `ip netns exec red ip addr`.
`netlab sh red` gives you a shell inside the namespace.

Then run `netlab check`.

## Review questions

<details><summary>Why can't a namespace ping its own address until lo is up?</summary>

Packets to any local address are routed via the `local` routing table to the
loopback device, even when the address is configured on another interface.
With `lo` down, there is no usable device to deliver them through.
</details>

<details><summary>You delete namespace red. What happens to veth-blue?</summary>

It is destroyed too. Destroying a namespace destroys its virtual interfaces,
and destroying one end of a veth pair destroys the other. (A physical NIC would
instead be returned to the root namespace.)
</details>

<details><summary>A process is listening on port 80 in the root namespace. Can a process in red also bind port 80?</summary>

Yes. Sockets and port numbers are per namespace.
</details>

<details><summary>How would you enter the network namespace of an arbitrary running process, e.g. a container?</summary>

`nsenter -t <pid> -n`, which opens `/proc/<pid>/ns/net` and calls `setns()`.
No `/run/netns` entry is needed; that directory is only an `ip netns` convention.
</details>

## Going deeper

- `man 7 network_namespaces`, `man 8 ip-netns`, `man 4 veth`
- `net/core/net_namespace.c` (`copy_net_ns`), `drivers/net/veth.c`
