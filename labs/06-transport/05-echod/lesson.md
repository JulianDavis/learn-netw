# 6.5 The sockets API in depth: an epoll server

## Why this matters

Every network service on Linux, from an 8 MB router's web interface to
nginx, is some arrangement of the same few calls: `socket`, `bind`,
`listen`, `accept`, `read`, `write`, `close`, and a way to wait on many
sockets at once. The differences between a service that survives the
internet and one that falls over are in the corners of those calls: what
`write()` does when the peer is slow, what `read()` returning 0 means,
which signal kills the process when a client disappears, why a restart
fails with "address already in use". Embedded network daemons are
single-threaded event loops more often than not, and when you reverse one
you are reading exactly the structure you build here. The bugs you learn
to avoid are the ones you will later look for.

## Concepts

**Two kinds of socket.** A *listening* socket never carries data. It owns a
port and a queue of connections that the kernel has already completed.
`accept()` takes one off the queue and returns a new descriptor, the
*connected* socket, which is the conversation with one client. A server
with a thousand clients has a thousand and one sockets on one port; the
kernel tells them apart by the full four-tuple.

**Blocking is the problem.** By default `accept()`, `read()` and `write()`
put the thread to sleep until they can make progress. One thread serving
several clients must never sleep on one of them, since that one client,
by simply sending nothing, would stall everybody else. Two ways out: a
thread or process per client (simple, costly in memory and switching), or
sockets that never block and one loop that is told which of them are
ready. This lab is the second.

**Non-blocking sockets.** With `O_NONBLOCK` set (`SOCK_NONBLOCK` at
creation, or as a flag to `accept4()`), a call that would have slept
returns -1 with `errno` `EAGAIN` instead. That is not an error; it means
"not now".

**epoll** is the readiness notification. You create an epoll instance,
register descriptors with the events you care about, and wait:

```c
int ep = epoll_create1(0);
struct epoll_event ev = { .events = EPOLLIN, .data.ptr = my_object };
epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
int n = epoll_wait(ep, events, MAX, -1);    /* sleeps until something is ready */
```

Each returned event carries the `data` you registered, so you get your own
object back without searching for it. The older `select()` and `poll()` do
the same job but are handed the whole list of descriptors on every call,
which costs time proportional to the number of clients even when one is
active.

| Event | Reported when |
|---|---|
| `EPOLLIN` | data can be read, a connection can be accepted, or the peer has closed (read returns 0) |
| `EPOLLOUT` | the send buffer has room |
| `EPOLLRDHUP` | the peer sent FIN |
| `EPOLLHUP`, `EPOLLERR` | the connection is gone or failed; always reported, asked for or not |

By default epoll is **level-triggered**: an event is reported on every
`epoll_wait()` for as long as the condition holds. With `EPOLLET`
(edge-triggered) it is reported once when the condition begins, and the
program must read or write until `EAGAIN` or it will never hear about that
socket again.

**The EPOLLOUT trap.** A socket is writable almost all the time. If you
leave `EPOLLOUT` registered when you have nothing to send, a
level-triggered `epoll_wait()` returns immediately, forever, and the
process burns a whole CPU doing nothing. Ask for `EPOLLOUT` only while you
hold data that would not go out, and stop asking as soon as it has.

**Short writes.** `write()` on a non-blocking socket takes as much as fits
into the send buffer and returns that count, which may be less than you
offered, or fails with `EAGAIN` when nothing fits. The rest is your
responsibility: keep it, ask for `EPOLLOUT`, continue when told. Dropping
the remainder corrupts the stream; retrying in a loop is a busy-wait;
blocking stalls every client.

**Back-pressure.** If a client sends faster than it reads, where does the
data go? If the server keeps reading it, into the server's memory, without
bound. The disciplined answer is to stop reading from a client whose
output is stuck. Then the server's receive buffer fills, the advertised
window closes (lab 6.4), and the client's own `write()` blocks: TCP's flow
control carries the pressure back to the source. This lab's design does
that with one fixed buffer per client: read only when the buffer is empty.

**End of stream.** `read()` returning 0 means the peer sent FIN: it will
send no more. It may still be reading, since it could have closed only its
sending direction with `shutdown(fd, SHUT_WR)`, so a server that still
owes data should send it before closing.

**Clients that vanish.** A read on a connection the peer has reset fails
with `ECONNRESET`. A write fails with `EPIPE`, and before returning that
error the kernel sends the process `SIGPIPE`, whose default action is to
kill it. A network server either ignores `SIGPIPE` or passes
`MSG_NOSIGNAL` to every `send()`. An error on one connection must close
that connection and nothing else.

**SO_REUSEADDR.** `bind()` normally fails with `EADDRINUSE` while any
socket of an earlier owner of the port still exists: a connection in
`TIME-WAIT`, or one that an old instance's client is still holding.
`SO_REUSEADDR`, set before `bind()`, permits the bind as long as no other
socket is *listening* on the port. Every server sets it.
`SO_REUSEPORT` is different: it lets several sockets listen on the same
port at once, and the kernel distributes incoming connections among them
by a hash of the four-tuple, one listener per worker process.

## In the kernel and in C

- `struct epoll_event` is `{ uint32_t events; epoll_data_t data; }`, where
  `data` is a union of `ptr`, `fd`, `u32`, `u64`. On x86-64 the structure
  is packed: 12 bytes, not 16.
- Inside the kernel (`fs/eventpoll.c`) an epoll instance is a
  `struct eventpoll` holding a red-black tree of `struct epitem`, one per
  registered descriptor, and a ready list. `epoll_ctl(ADD)` hooks
  `ep_poll_callback()` into the socket's wait queue. When TCP has news it
  calls `sk->sk_data_ready()` or `sk->sk_write_space()`, which wake that
  queue; the callback puts the item on the ready list and wakes whoever
  sleeps in `epoll_wait()`. Nothing is scanned, which is why the cost does
  not grow with the number of idle sockets.
- Whether a TCP socket is ready is decided by `tcp_poll()`
  (`net/ipv4/tcp.c`): readable if the receive queue holds data or the peer
  has shut down, writable if the send buffer has enough free space,
  `EPOLLHUP` if both directions are shut. A listening socket is readable
  when its accept queue is not empty.
- `accept4()` → `inet_csk_accept()` removes a completed connection from
  the listener's queue. `send()` → `tcp_sendmsg()` copies into the send
  buffer until it is full; `recv()` → `tcp_recvmsg()` copies out of the
  receive queue.
- `EPIPE` and the signal come from `sk_stream_error()`, called when
  `tcp_sendmsg()` finds the socket shut down for sending; `MSG_NOSIGNAL`
  suppresses the `send_sig(SIGPIPE, current, 0)`.
- Closing a descriptor removes it from every epoll set, provided no
  duplicate of it (`dup()`, `fork()`) is still open.
- Constants as they appear in a binary: `EPOLLIN` 0x001, `EPOLLOUT` 0x004,
  `EPOLLERR` 0x008, `EPOLLHUP` 0x010, `EPOLLRDHUP` 0x2000, `EPOLLET`
  0x80000000; `EPOLL_CTL_ADD` 1, `EPOLL_CTL_DEL` 2, `EPOLL_CTL_MOD` 3;
  `SOCK_NONBLOCK` and `O_NONBLOCK` 0x800; `MSG_NOSIGNAL` 0x4000,
  `MSG_DONTWAIT` 0x40; at level `SOL_SOCKET` (1), `SO_REUSEADDR` is 2 and
  `SO_REUSEPORT` 15.
- In a disassembler an event loop is unmistakable: one call to
  `epoll_wait` (or `poll`, `select`) at the head of an endless loop, then a
  loop over the returned array in steps of 12 bytes, a test of the
  `events` word against 1, 4 and 0x18, and an indirect call or switch on
  what `data` points to. The per-connection object is the thing to
  reconstruct first: it holds the descriptor, the buffers with their fill
  levels, and usually a state field or a handler pointer, and every parsing
  function receives it. A handler that copies from the socket into a
  fixed buffer inside that object, using a length it did not compare with
  the buffer's size, is the classic finding.

## Lab

```
 h1 .1 ------------ .2 srv
       10.6.5.0/24
```

`echod.c` has the event loop, `struct conn` and two helpers. You write the
four functions marked TODO. `netlab status` prints the commands for the
four test clients (`basic`, `many`, `big`, `rst`); each prints `ok` or the
reason it failed.

1. Read `main()` and the helpers first. How does the loop tell the
   listening socket from a client? What does `want()` change, and what
   does closing a descriptor do to the epoll set?
2. Implement `make_listener()`. Start the server with
   `netlab sh srv ./bin/echod 7777` and check `ss -ltn` on srv: which
   address is it bound to, and what is in the `Send-Q` column?
3. Implement `accept_all()`, `conn_readable()` and `conn_flush()`. Try it by
   hand from h1 (`exec 3<>/dev/tcp/10.6.5.2/7777`, `echo hi >&3`,
   `read -t 1 l <&3; echo "$l"`), then run the `basic` and `many` clients.
   `many` keeps one extra client connected and silent throughout: what
   would a blocking `read()` on that one do to the others?
4. Run the `big` client. It sends 2 MB without reading anything, then
   half-closes, then reads everything back and compares. While it runs,
   look at `ss -tnm` on srv. If the test fails, decide which of these your
   server did: blocked in `write()`, threw away what did not fit, or kept
   reading into a buffer it could not empty.
5. With one idle client connected, look at the server in `top` on srv. If
   it uses CPU, find the event you left registered.
6. Run the `rst` client: five clients send data and then abort their
   connections. Your server must still be running and serving afterwards.
   The tests cannot reliably provoke `SIGPIPE`, so check by reading your
   code: what happens in your `conn_flush()` when the peer is gone?
7. Connect a client from h1 and leave it open. Stop the server with Ctrl-C
   and start it again at once. Look at `ss -tan` on srv: what is left of
   the old instance? Remove `SO_REUSEADDR` temporarily and repeat.
8. Optional. Start two servers on the same port with `SO_REUSEPORT` set in
   both and see which one each of several connections reaches.

Then run `netlab check`.

## Review questions

<details><summary>A level-triggered epoll server uses 100% CPU with a single idle client connected. What is the most likely bug?</summary>

It registered the client for `EPOLLOUT` and never removed it. An idle
connection's send buffer is empty, so the socket is writable, and
level-triggered epoll reports that on every call: `epoll_wait()` never
sleeps. The fix is to request `EPOLLOUT` only while there is unsent data,
and to go back to `EPOLLIN` alone once it is written. (An ignored
`EPOLLHUP` or `EPOLLERR`, or a full descriptor table that makes `accept()`
fail while the listener stays readable, produce the same symptom.)
</details>

<details><summary>Why must the echo server stop reading from a client whose output is blocked, instead of buffering what arrives?</summary>

Because the client decides how much arrives. A client that sends without
reading would make the server allocate without limit: a memory-exhaustion
attack that needs one connection. Not reading lets the kernel's receive
buffer fill, the window close, and the client's own sends stall. The
amount held per client is then bounded by the socket buffers plus the
server's one fixed buffer, whatever the client does.
</details>

<details><summary>read() returns 0 on a connection for which the server still holds unsent data. What should it do, and why not close at once?</summary>

Send the remaining data, then close. A return of 0 means the peer will
send no more; it says nothing about whether the peer is still receiving. A
client that uses `shutdown(SHUT_WR)` to say "that was my whole request"
and then waits for the answer is common (HTTP/1.0 clients, `nc`, any
"send file, read result" tool). Closing immediately would lose the reply,
and closing with unread data in the receive buffer would even send a RST.
</details>

<details><summary>A daemon dies silently now and then when clients disconnect, with no crash dump. What is the cause and the one-line fix?</summary>

`SIGPIPE`. The daemon wrote to a connection the peer had already reset; the
kernel delivered the signal, whose default action terminates the process
without a core dump. The exit status shows it (terminated by signal 13).
Fix: `signal(SIGPIPE, SIG_IGN)` at start, or `MSG_NOSIGNAL` on every
`send()`. The write then fails with `EPIPE`, which the code handles like
any other error on that connection.
</details>

<details><summary>What is the difference between what SO_REUSEADDR and SO_REUSEPORT allow?</summary>

`SO_REUSEADDR` allows binding a port although connections from a previous
use of it still exist (in `TIME-WAIT`, or established and owned by another
socket), as long as nobody is listening on it. It is about restarting.
`SO_REUSEPORT` allows several sockets to listen on the same address and
port at the same time; the kernel spreads new connections over them. It is
about running several workers, and all the sockets must set it and belong
to the same user.
</details>

## Going deeper

- `man 7 epoll` (including its questions-and-answers section), `man 2
  epoll_ctl`, `man 2 accept4`, `man 7 socket` (`SO_REUSEADDR`,
  `SO_REUSEPORT`, `SO_LINGER`), `man 2 shutdown`, `man 7 signal`
- `fs/eventpoll.c` (`ep_poll_callback`, `ep_send_events`),
  `net/ipv4/tcp.c` (`tcp_poll`, `tcp_sendmsg_locked`, `tcp_recvmsg`),
  `net/ipv4/inet_connection_sock.c` (`inet_csk_accept`)
- Dan Kegel, "The C10K problem", for the history of why this API exists
- `EPOLLEXCLUSIVE` and `EPOLLONESHOT` in `man 2 epoll_ctl`, for loops
  shared by several threads; `io_uring(7)` for the completion-based
  successor
- libevent, libuv and the event loops inside nginx, lighttpd, dnsmasq and
  busybox: the same loop, with timers added
