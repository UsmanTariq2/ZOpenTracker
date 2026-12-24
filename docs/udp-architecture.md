# UDP architecture

This document covers how ZOpenTracker receives and answers BEP 15 UDP
tracker traffic: sockets, I/O backends, the order of request checks,
connection IDs, the connect limiter, the knobs and their automatic values,
and measurements. The code is in `src/runtime/udp_io.zig` (backends),
`src/runtime/listener.zig` (sockets, `recvmmsg`/`sendmmsg`),
`src/runtime/cpus.zig` (usable CPUs), `src/server.zig` (`planUdpPath`,
`bindUdpSockets`, `handleUdp`), `src/protocol/connection_token.zig`,
`src/protocol/udp.zig` and `src/rate_limit.zig`.

## Per-platform summary

| Platform | Sockets | I/O backend | Batch | Notes |
|---|---|---|---|---|
| Linux server (x86_64, aarch64, riscv64) | one for up to 8 workers, then one for every 4 (`shared` or `reuseport` to choose) | `mmsg` (`uring` opt-in) | 16 (4 on 1–2 CPU hosts) | |
| Linux under 128 MiB RAM | one shared socket | `blocking` | 1 | |
| Embedded library (`-Dprofile=embedded`) | shared | `blocking` | 1 | connect sketch has 4,096 slots |
| Windows | one shared socket, `SO_EXCLUSIVEADDRUSE`, `SIO_UDP_CONNRESET` and `SIO_UDP_NETRESET` off | `blocking` | 1 | |
| Other POSIX | one shared socket | `blocking` | 1 | |

Only 64-bit targets are supported (x86_64, aarch64, riscv64). The Linux
target is 7.3. Nothing is gated on the kernel version: features are probed
at run time and every probe has a fallback.

## Knobs (`udp` block)

| Key | Default | Meaning |
|---|---|---|
| `workers` | `0` = automatic, see below | UDP worker threads (1–1024) |
| `socket_mode` | `auto` | `auto`, `shared`, `reuseport` (Linux only) |
| `io_backend` | `auto` | `auto`, `uring`, `mmsg` (Linux only), `blocking` |
| `receive_batch_size` | `0` = automatic | datagrams per `recvmmsg`/`sendmmsg` (1–16; above 1 only on Linux) |
| `receive_buffer_bytes`, `send_buffer_bytes` | 4 MiB | requested `SO_RCVBUF`/`SO_SNDBUF` |
| `connect_limit_per_prefix` | `0` = `rate_limits.burst` | connects per second per /24 or /64 |
| `connect_replies_per_second` | `0` = 100,000 (5,000 embedded) | global connect-reply ceiling |

The connect limits apply while `rate_limits.enabled` is true. Explicit
`reuseport`, `uring` or `mmsg` on a non-Linux build fail validation
(`UdpModeRequiresLinux`). Explicit `uring` on a host where the probe fails
stops startup with the probe's reason. There is no busy-poll knob:
`SO_BUSY_POLL` stays off.

## Automatic choices

The rules are in `config.planUdp`, with tests for each platform.

- **Usable CPUs** (`runtime/cpus.zig`) is the smaller of the
  `sched_getaffinity` count and the cgroup v2 `cpu.max` quota, rounded up,
  taking the tightest quota on the path from the process's cgroup to the
  root. Containers limited by quota therefore get a matching worker count.
  The default is one worker per CPU up to 8, 8 up to 16 CPUs, and then one more
  for every 4 CPUs.
- **Sockets.** On Linux, up to 8 workers share one socket, and more get one
  `SO_REUSEPORT` socket for every 4 (see [measurements](#more-than-8-workers)).
  `shared` always uses one, `reuseport` one per worker. Four workers on a socket
  seldom wait for each other. They still even out the load, and a datagram does
  not wait because one worker lost its CPU. The first socket is bound without
  `SO_REUSEPORT`, which fails if another tracker has the port, and gets the option
  afterwards. If a later socket is refused, `auto` closes the group, logs a warning
  and falls back to one socket. Explicit `reuseport` fails startup instead.
- **Worker count.** If TCP plus UDP workers exceed the usable CPUs, the
  server logs it at startup: as a warning when a count was configured, as
  information when both are automatic.
- **Backend.** On Linux, `auto` selects `mmsg`. io_uring becomes the first
  choice only if it measures ≥ 5% faster at 1, 4 and 8 workers
  (`udp_prefer_uring` in `server.zig`). It wins only at 1 worker. With
  that flag set, a failed probe logs its reason and keeps `mmsg`. On a
  constrained host (embedded library, < 128 MiB RAM) and on other
  platforms, `auto` selects `blocking`.
- **Batch.** 16 on Linux, 4 on hosts with 1–2 usable CPUs (shorter bursts
  keep latency down when the worker shares a core), 1 for `blocking`.
- The JSON log has the result, for example
  `UDP tracker ready on [::]:6969 using BEP 15 (1 socket, mmsg I/O, batch 16)`.
- **Buffers.** After setting them, the server reads `SO_RCVBUF`/`SO_SNDBUF`
  back. Linux reports double the usable size, which the read-back halves.
  If the kernel clamped either buffer to `net.core.rmem_max`/`wmem_max`,
  the server logs both sizes and the sysctls to raise.

## Socket hardening

- **No `SO_REUSEADDR` on UDP.** On a datagram socket it lets any process of
  any user bind the same port and receive a share of the traffic. It also
  made Linux hand out duplicate ephemeral ports to load-generator sockets
  (134 duplicates in 3,000 binds), which misrouted replies. TCP keeps it for
  fast restarts. A regression test checks that a second bind fails and that
  256 ephemeral binds get unique ports.
- **`SO_REUSEPORT` and same-UID hijack.** Linux only lets sockets of the
  same effective UID join a reuseport group. Another process running as the
  tracker's user can still join and receive part of the traffic. Run the
  tracker under a dedicated service UID that nothing else uses.
- **Windows.** Sockets use `SO_EXCLUSIVEADDRUSE`. `SIO_UDP_CONNRESET` and
  `SIO_UDP_NETRESET` are set to `FALSE`, so an ICMP port-unreachable caused
  by one spoofed or departed client cannot make the next `recvfrom` fail
  for every worker.
- **Amplification.** Connect replies are the same size as the request
  (16 bytes). Announce replies need a valid connection ID, which proves that
  the source can receive. That leaves only connects open to reflection, and
  the connect limiter below caps them.

## Request path

```
recv (backend) -> parse in place -> connect?  -> connect sketch -> issue ID -> reply
                                  -> announce/scrape -> validate ID -> prefix limiter
                                                      -> policy (shared lock) -> store -> reply
```

- **Zero-copy parse.** `udp.parse(packet, &scratch)` returns views into
  the datagram: `url_data` is a slice, and scrape `hashes` is a slice of
  20-byte hashes. Only BEP 41 URLData split over several options is joined
  in a 512-byte caller-owned scratch. `udp.Request` shrank from about
  1.5 KB, which was copied by value, to under 160 bytes.
- **Validate before limiting.** An announce or scrape is checked against
  its connection ID (one SipHash) before it is charged to the per-prefix
  token bucket. Forged IDs cannot spend a real prefix's tokens or grow the
  limiter's prefix table.
- **Per-worker counters.** UDP counters (datagrams, connects, announces,
  scrapes, errors, rate-limited) sit in one cache-line-aligned block per
  worker (`metrics.UdpWorkerCounters`). `/metrics` reports totals. At
  shutdown the server logs the fewest and the most datagrams of a worker,
  which shows how evenly they were spread.
- **Policy lock.** Every announce reads the policy under a shared lock
  (`core/reader_lock.zig`). Each thread counts itself in a cache line of its
  own, and a change of the policy, which is rare, looks at all 512 of them
  (0.4 µs). A plain `RwLock` allows about 30 million reads per second on 8 or
  16 threads and does not get faster with more; this lock allowed 1,700 million
  on 16. At 8 workers an announce costs the same with either. The difference
  counts on machines with many more cores.

## Connection IDs

```
id = (SipHash-2-4(k, family || address || slice) & ~1) | (slice & 1)
slice = now / connection_slice_seconds
```

- The low bit carries the parity of the slice the ID was issued in. To
  validate, the server picks the current slice when the parity matches and
  the previous slice otherwise, then computes **one** MAC. In slice 0, a
  parity mismatch would mean slice −1, so it is rejected without a MAC. An
  ID is valid for one to two slices.
- `k` (128 bits) is derived with HMAC-SHA256 from the 32-byte
  `connection_secret_file`, or from the OS CSPRNG when there is no file.
  The key is zeroed on shutdown.
- **Security argument.** SipHash-2-4 is a PRF under a secret 128-bit key.
  The ID carries 63 MAC bits, so an off-path attacker who cannot see replies
  to the victim address succeeds with probability 2^-63 per guess. Every
  guess costs a datagram, and the connect and prefix limiters bound the rate.
  The key rotates at least on every restart when there is no secret file.
  With a file, rotating the file rotates the key. Never use SipHash-1-3 here:
  its reduced rounds are meant for hash-table flooding resistance, not for
  a MAC.
- **Upgrade.** IDs issued by an older build (HMAC-SHA256) are rejected
  after upgrading. Clients see their next announce dropped, reconnect, and
  carry on. It is a one-time cost of one connect round trip per client.
- Measured cost of one validation: 16.6 ns, against 70.6 ns (current slice)
  and 141 ns (previous slice, two MACs) for the old HMAC-SHA256.

## Connect limiter

Connects arrive before any proof of address, so the limiter must cost
almost nothing. Its goal is to **cap reflection and CPU, not to give each
client a fair share**.

- It is a count-min sketch of u32 counters: 64 Ki slots on servers, 4 Ki in
  the embedded library. Each source prefix (IPv4 /24, IPv6 /64) hashes to
  two slots. Every connect charges both, and it is allowed while the
  smaller count is within `connect_limit_per_prefix` for the current
  second. Collisions only overestimate, so a prefix can be limited early,
  never late.
- Every second the counters reset and the hash is rekeyed from a random
  base seed, so collisions cannot be learned and reused.
- A global ceiling, `connect_replies_per_second`, bounds connect replies
  from all sources together. Workers claim it from one counter in chunks of
  32, so the hot path touches no shared cache line for it.
- One sketch is shared by all workers with relaxed atomics. At 8 threads a
  shared sketch costs 29.7 ns per connect and per-worker sketches cost
  17.6 ns. Before chunking, the shared global counter cost 123 ns. Per-worker
  sketches would multiply the per-prefix limit by the number of reuseport
  sockets a prefix's flows hash to, so the 12 ns is worth paying.

## I/O backends

Backends plug in behind one interface (`udp_io.runWorker`). The handler
gets each datagram and a `Sink` for replies.

- **`blocking`**: one `recvfrom` (100 ms timeout) and one `sendto` per
  datagram. Works everywhere.
- **`mmsg`**: `recvmmsg` with `MSG_WAITFORONE`, then the batch is handled,
  then replies are flushed with `sendmmsg`. A partial `sendmmsg` continues
  from the first unsent message, `EINTR` retries, `EAGAIN` drops the rest
  of the batch and counts it as UDP errors, and any other per-message error
  skips that message. If `recvmmsg` is refused (seccomp) the worker falls
  back to `blocking` and logs a warning. The batch arrays are heap-allocated.
- **`uring`**: one ring per worker. Details:
  - Setup flags: `SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN | SUBMIT_ALL`
    and `CQSIZE`, with 128 SQEs and 256 CQEs. The socket is a registered
    (fixed) file.
  - Receive is a multishot `RECVMSG` into a provided buffer ring of 2 KiB
    slots. Each completion carries an `io_uring_recvmsg_out` header, the
    source address and the payload in one buffer. The buffer goes back to
    the ring right after the handler returns.
  - When a multishot ends (no `IORING_CQE_F_MORE`, for example after
    buffers ran out), it is re-armed. `ENOBUFS` increments
    `zopentracker_udp_receive_buffers_exhausted_total`.
  - Replies are `SENDMSG` SQEs from 256 send slots. They are submitted by
    the same `io_uring_enter` that waits for the next completions. When no
    slot or SQE is free, a reply goes out through a `sendmmsg` overflow
    batch instead of being dropped.
  - A 100 ms timeout SQE lets the worker notice shutdown.
  - On shutdown the worker cancels the receive and the timer, waits for
    their completions and for in-flight sends, then unregisters the socket,
    so the port is free as soon as the process exits. `SIGKILL` skips this
    step; see [restart after a crash](#restart-after-a-crash).
  - Buffer-ring entries are half of `receive_buffer_bytes` in 2 KiB slots,
    clamped to 32–1,024 and rounded down to a power of two (4 MiB gives
    1,024 entries, 2 MiB of buffers per worker).
  - Not used: send-zc (replies are tiny), SQPOLL (burns a core per ring),
    zcrx, incremental buffer consumption (`IOU_PBUF_RING_INC`), and NAPI
    busy polling.
  - Not used automatically on boards under 128 MiB or in the embedded
    library.
  - The ring file descriptor itself is not registered: the standard
    library's `enter` does not support `IORING_ENTER_REGISTERED_RING`.
  - **Probe** (`udp_io.probeUring`): create a ring with the worker's flags,
    check `RECVMSG`, `SENDMSG`, `TIMEOUT` and `ASYNC_CANCEL` with `IORING_REGISTER_PROBE`,
    and register a provided buffer ring. `EPERM` reports
    `kernel.io_uring_disabled` or a seccomp profile (Docker and Kubernetes
    defaults block io_uring). The kernel version is never consulted.
  - If a ring fails at run time, the worker logs the error and continues on
    `mmsg`.
  - Written on `std.os.linux.IoUring` in Zig, without liburing.

## Restart after a crash

The kernel tears down the rings of a dead process asynchronously, and a
ring holds a reference to its socket. After `SIGKILL` the UDP port therefore
stays bound for a moment after the process has been reaped. Measured with
one ring per process, 200 kills per variant, on an idle host:

| Variant | Port still held | Median | Maximum |
|---|---:|---:|---:|
| No io_uring | 0 / 200 | 0 ms | 0 ms |
| Ring that does not reference the socket | 0 / 200 | 0 ms | 0 ms |
| Registered (fixed) file, no receive | 200 / 200 | 21.8 ms | 36.3 ms |
| Registered file, one-shot receive | 200 / 200 | 20.9 ms | 32.8 ms |
| Registered file, multishot receive (what `uring` uses) | 200 / 200 | 21.8 ms | 36.8 ms |
| As above without `DEFER_TASKRUN` | 200 / 200 | 53.8 ms | 55.3 ms |
| Plain descriptor, one-shot receive | 200 / 200 | 2.8 ms | 3.0 ms |
| Plain descriptor, multishot receive | 200 / 200 | 2.8 ms | 3.1 ms |
| Plain descriptor, multishot, without `DEFER_TASKRUN` | 162 / 200 | 1.9 ms | 3.0 ms |

The registered file causes most of the delay. Any pending receive adds about
3 ms, multishot or not, so dropping the registered file would not remove the
problem.

On Linux the first UDP bind therefore retries `AddressInUse` every 5 ms for
at most 250 ms (`udp_bind_retry_milliseconds`), whichever backend the new
process uses, because the dead one may have used `uring`. It logs a warning
with the time it waited. A port that another process really holds still
fails with `AddressInUse` after 250 ms. The retry never sets an address-reuse
option. Two bugs were fixed here:

- **Clean restart.** Before the worker unregistered its socket on shutdown,
  34 of 60 immediate restarts after `SIGTERM` failed. Now 0 of 100 fail,
  and none of them needs the retry.
- **Crash restart.** 50 of 50 restarts after `SIGKILL` under live traffic
  succeed with 8 workers. The longest wait was 35 ms (21 ms with 32 busy
  loops competing for the CPU).

## CPU steering and busy polling (design only)

- **`SO_INCOMING_CPU` / reuseport CPU steering.** With a classic BPF
  program attached with `SO_ATTACH_REUSEPORT_CBPF` that returns
  `cpu % workers`, the socket chosen is the one whose worker runs on the CPU
  that took the interrupt. That keeps a flow's packets, softirq and worker
  on one core. It only pays off when each worker is pinned to a CPU and
  NIC RSS queues map one-to-one onto those CPUs. It does nothing on
  loopback, and it pulls in pinning policy the tracker does not have. If
  added later, it should be opt-in as `socket_mode = reuseport_cpu`, with
  worker pinning, and it needs measurement on real NIC hardware.
- **Busy polling** (`SO_BUSY_POLL`, `SO_PREFER_BUSY_POLL`, io_uring NAPI)
  trades a spinning core for latency. Tracker replies are not latency
  bound, so it stays off and has no knob.

## Measurements

Setup: Ryzen 7 9700X (8 cores, 16 threads), Linux 7.3.8, Zig 0.17.1,
`-Doptimize=fast`, 1,024 client sockets with 1,024 distinct source addresses
(8 processes × 128 sockets, 16 announces in flight per process), rate limits
off. Server threads were pinned to CPUs 0 to w−1 and clients to 8–15.
Configurations alternated with a rotating order, six repeats each, and a
run was repeated when other processes used more than one CPU. Figures are
the median with the range, in thousands of announces per second. "Before"
is commit ec3dfc3 (shared socket, blocking, HMAC-SHA256 IDs).

| Configuration | 1 worker | 2 workers | 4 workers | 8 workers |
|---|---:|---:|---:|---:|
| Before | 435 (416–448) | 773 (724–833) | 1,175 (1,162–1,190) | 1,989 (1,956–2,009) |
| shared, blocking | 430 (420–453) | 785 (743–850) | 1,195 (1,167–1,206) | 2,024 (1,972–2,033) |
| **shared, mmsg (default)** | 529 (507–583) | 889 (872–941) | 1,476 (1,460–1,495) | 1,892 (1,829–1,924) |
| shared, uring | 603 (534–614) | 860 (829–871) | 1,288 (1,261–1,302) | 1,513 (1,478–1,541) |
| reuseport, mmsg | — | 841 (830–851) | 1,286 (1,215–1,297) | 1,621 (1,585–1,639) |
| reuseport, uring | — | 873 (854–877) | 1,226 (1,182–1,238) | 1,522 (1,515–1,551) |

A second series of five repeats measured the server's own CPU time per
announce (user and system, without softirq work charged to other tasks):

| Configuration | 1 worker | 4 workers | 8 workers |
|---|---:|---:|---:|
| shared, blocking | 1,475 ns | 2,233 ns | 2,741 ns |
| shared, mmsg | 1,091 ns | 1,566 ns | 2,558 ns |
| shared, uring | 916 ns | 1,841 ns | 3,775 ns |
| reuseport, mmsg | — | 1,433 ns | 1,700 ns |

This table compares designs, from a build for speed at the time of the change. The
published build of 0.4.0 answered 804,000, 1,201,000, 1,998,000 and 2,092,000
announces per second with 1, 2, 4 and 8 workers
([result](../bench/results/2026-12-24-published-build.md)).

What this says:

- **mmsg against blocking:** +23% at 1 worker, +13% at 2, +24% at 4 and
  −7% at 8. Against that commit, the default is 5% slower at
  8 workers. Those workers are only about 60% busy, so the loopback clients
  limit that row, and mmsg spends 7% less CPU per announce there. It stays
  the default.
- **io_uring against mmsg (shared):** +14% at 1 worker, −3% at 2, −13% at 4
  and −20% at 8. It fails the rule, so it stays opt-in. It is worth trying
  on a single-worker host. The crash-restart delay above is a second reason
  not to make it the default.
- **reuseport against shared (mmsg):** −5% at 2 workers, −13% at 4 and −14%
  at 8. In an earlier run, the kernel's flow hash gave the 8 workers between
  77,000 and 113,000 datagrams each, and these clients wait for replies, so
  the busiest worker sets the pace. It uses a third less CPU per announce at
  8 workers, so it may win with independent clients and a multi-queue NIC.
  That has not been measured.

### More than 8 workers

Measured on 23 December 2026, with the server on 8 CPUs (4 cores), the clients on
the other 8, 512 client sockets and otherwise as above. Medians of seven runs:
millions of announces per second, server CPU time per announce, and the busiest
worker against the average.

| Sockets | 16 workers | 32 workers | 64 workers |
|---|---:|---:|---:|
| one | 2.05, 2,329 ns, 1.05 | 2.13, 2,600 ns, 1.06 | 1.85, 3,508 ns, 1.07 |
| one for 16 workers | as above | 2.34, 2,412 ns, 1.06 | 2.19, 2,758 ns, 1.13 |
| one for 8 | 2.25, 2,104 ns, 1.07 | 2.42, 2,192 ns, 1.11 | 2.40, 2,333 ns, 1.24 |
| **one for 4 (default)** | 2.26, 1,950 ns, 1.10 | 2.60, 1,904 ns, 1.23 | 2.49, 2,042 ns, 1.34 |
| one for 2 | 2.23, 1,688 ns, 1.19 | 2.57, 1,725 ns, 1.28 | 2.50, 1,754 ns, 1.57 |
| one per worker | 2.23, 1,471 ns, 1.28 | 2.66, 1,462 ns, 1.62 | 2.69, 1,500 ns, 1.88 |

Four workers per socket reach nearly the best rate and share the load better than
fewer. With `reuseport`, each socket depends on a single worker, but it costs the
least CPU time and is worth a try on a machine that does nothing else. These builds
have no safety checks, unlike the published ones. With checks, five runs gave 2.15
million with one socket and 2.73 with one for 4 for 16 workers, and 1.81 and 2.55
for 64. The number
of sockets has no cost of its own: the kernel took 850 ns to deliver a datagram
with one socket on the port and with 1,024.

This says how workers get in each other's way, not how fast a machine with more
CPUs is. We have not measured one.

Limits: loopback only, and the clients run on the SMT siblings of the server
cores. The load generator requests no peers, and the tracker never hands out
loopback addresses, so every reply is the 20-byte minimum. Replies with a peer
list cost more. Repeat on a real NIC before changing a default. To reproduce one
cell:

```text
zig build bench-udp-scaling -Doptimize=fast -- --server-cpus 0-3 \
  --client-cpus 8-15 --clients 8 --workers 4 --sockets 128 --sources \
  --mode shared --backend mmsg --runs 6
```
