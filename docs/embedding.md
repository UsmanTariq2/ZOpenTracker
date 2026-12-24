# Embedding ZOpenTracker in a Zig application

There are two ways to embed ZOpenTracker:

| | Core module (`zopentracker-core`) | Embedded profile (`zopentracker-embedded`, `libzopentracker.a`) |
| --- | --- | --- |
| What runs | One in-memory tracker per `Tracker`; the host owns sockets and threads | The full service: listeners, durable store, accounting, TLS, enforcement |
| Management | Typed calls (`register`, `replaceRegistrations`, `counts`) | The complete management API, called in-process (Zig or C) |
| Dependencies | None (no libc, storage engine or TLS) | libc, the vendored store and TLS backend |
| WebUI assets | Never | Never (checked by `zig build test-embedded`) |
| Management listener | Never | Only if the host's configuration enables `admin` or remote `management` |
| Multicast (mDNS) | Never | Only if the host's configuration enables `local_network.mdns` |

The rest of this guide first describes the embedded profile, then the core
module.

## Embedded profile: full service with in-process management

Build it with

```sh
zig build -Dprofile=embedded        # installs lib/libzopentracker.a and include/zopentracker.h
zig build example-host              # Zig host: start, manage, shut down
zig build test-embedded             # asset scan + Zig and C host examples
```

`-Dprofile=embedded` installs only the static library and header; the
standalone executable is not built. The library, the Zig host module and the
examples are compiled with the `webui` feature off, so the browser console
(`src/admin/index.html`, `app.css`, `app.bundle`) is not linked and `/admin/`
answers 404. `test-embedded` searches every embedded artifact for 64-byte
windows of each asset and fails if one is found, and checks that the
standalone executable still contains all of them. `-Dwebui=false` builds a
headless standalone executable (API only) the same way.

### Zig hosts

Import the `zopentracker-embedded` module and use `zopentracker.host`:

```zig
const zt = @import("zopentracker");

// Once: create a data directory and keep the administrator token secret.
var token = try zt.host.initialize(io, gpa, "tracker-data", "operator", 6969);

var host = zt.host.Host.init(io);
var service = try io.concurrent(zt.host.Host.run, .{ &host, gpa, "tracker-data/zopentracker.json" });
try host.waitReady(.fromSeconds(10));

var reply = try host.manage(gpa, .{
    .method = .POST,
    .path = "users", // or "/admin/v1/users"
    .token = &token,
    .idempotency_key = "create-alice",
    .body = "{\"name\":\"alice\",\"issue_http_passkey\":true}",
});
defer reply.deinit(gpa); // reply.status == 201, reply.body is the JSON

host.stop(); // or POST shutdown through manage()
try service.await(io);
```

`initialize` writes a loopback plaintext tracker on the chosen TCP/UDP port
with `admin.enabled = false` and remote management off. Edit
`zopentracker.json` (see the [administrator guide](administrator-guide.md))
to change binding, enable TLS or private operation before `run`.

Contract:

- `Host.run` loads and validates the configuration, opens the store and
  serves until `stop` or an authenticated `POST shutdown`. It installs no
  signal handlers. Run it on a host-owned thread or `io.concurrent` task.
- The allocator given to `run` holds the configuration only. The service
  itself uses the one in [src/heap.zig](../src/heap.zig), as the standalone
  program does and as everything behind the C ABI does. What you allocate stays
  with your allocator.
- Mbed TLS keeps using libc. Its allocator functions are global to the process,
  and the host may have used it already. In a static musl program the memory of
  libc grows with each TLS connection; to avoid that, call
  `zt.tls.useOwnMemory()` (`zt_use_own_tls_memory()` in C) before anything in the
  process uses Mbed TLS. Later it is not safe: memory from one allocator would
  go back to the other. The call is refused (`error.TooLate`,
  `ZT_ERROR_TOO_LATE`) once `psa_crypto_init` has run, but it cannot notice a
  host that took memory from Mbed TLS without that, or that installed its own
  allocator functions. With OpenSSL the call has no effect.
- `Host.manage` runs one request through the same authenticated dispatcher
  as the network listeners: bearer token, idempotency, validation, audit and
  publication are identical, only the socket is missing. Any thread may call
  it while `run` is active; it returns `error.ServiceNotRunning` otherwise.
  Requests and routes are those of the [management API](web-api.md).
  Responses are owned by the supplied allocator and are zeroed on `deinit`.
- Without settings of its own, UDP is made for small machines here: one packet per
  system call, and at most 5,000 replies to connects per second. A busy tracker
  needs [`udp.io_backend`](administrator-guide.md#udp) and
  `udp.connect_replies_per_second`.
- Shutdown is process-wide: run at most one service per process.

### C hosts

`include/zopentracker.h` exposes the same contract: `zt_initialize`,
`zt_host_create`, `zt_host_run` (blocking), `zt_host_wait_ready`,
`zt_host_manage`, `zt_host_stop`, `zt_host_destroy` and
`zt_use_own_tls_memory`, plus `zt_version()` and the `ZT_VERSION_*` macros (compatibility rules in
[Releasing](releasing.md#embedded-library-api-and-abi-policy)). Link
`libzopentracker.a` with libc and pthread (on Windows also `ws2_32`,
`bcrypt` and `advapi32`). The C ABI is implemented in Zig
([src/capi.zig](../src/capi.zig), `export fn`) and the header is
hand-written. [examples/host_c_abi.zig](../examples/host_c_abi.zig) calls
only the declarations the build translates from `zopentracker.h`, linked
against `libzopentracker.a`, so a header/export mismatch fails
`test-embedded`: it runs the service on a thread, creates and lists a group
in-process, checks the buffer bound and stops it.
`zt_host_manage` copies the response body into a caller buffer and returns
`ZT_ERROR_BUFFER_TOO_SMALL` with the required length in `*out_len` when it
does not fit.

## Core module (socket-free tracker)

The `zopentracker-core` module provides one in-memory tracker per `Tracker`
instance. It opens no listeners or files, installs no signal handlers, and
starts no worker threads. The host provides an allocator, `std.Io`, scheduling,
source addresses and any private identity checks. This module can be linked
without libc, libmdbx or mbedTLS. The full `zopentracker` module exports the
same API under `embedded`. Import one of these two modules in a program.

The standalone server owns the management UI, TLS, accounting, enforcement, audit,
reachability and service lifecycle. An embedded instance has independent,
volatile state. It never connects to a running server or its database.

## Run the example

From the ZOpenTracker checkout with Zig 0.17.1, run

```sh
zig build example-embedded
zig test src/embedded.zig
```

[The example](../examples/embedded.zig) registers an allowlisted public
torrent, announces one seed through the typed API, then reads its bencoded
scrape response through the HTTP adapter. Both paths use the same state.

## Add the package to a host

For sibling checkouts, add this field to the host's `build.zig.zon`,
merging existing dependencies.

```zig
.dependencies = .{ .zopentracker = .{ .path = "../ZOpenTracker" } },
```

In the host's `build.zig`, after creating the executable `host`, add

```zig
const dep = b.dependency("zopentracker", .{ .target = target, .optimize = optimize });
host.root_module.addImport("zopentracker-core", dep.module("zopentracker-core"));
```

A minimal application can now use

```zig
const std = @import("std");
const zt = @import("zopentracker-core");

pub fn main(init: std.process.Init) !void {
    var tracker = try zt.Tracker.init(init.io, init.gpa, .{
        .store = .{ .shard_count = 8, .auto_register_public = false },
    });
    defer tracker.deinit();

    const hash = "abcdefghijklmnopqrst".*;
    try tracker.register(hash, .public, 0);
    // Dispatch work through &tracker and join all workers before returning.
}
```

## Ownership and concurrency

- Keep the tracker at a stable address after initialization. Pass a pointer
  to workers. Use a thread-safe allocator and I/O backend when sharing it.
  Do not copy the live value or mutate its implementation fields.
- Each call needs its own request and output storage. A returned body
  aliases the supplied output array until the next write. Do not reuse it
  until asynchronous transmission completes. Inputs are borrowed for the
  duration of the call.
- Call `maintain(tracker.now(), budget)` periodically, for example once a
  second with a budget of 4096. The budget applies separately to prefix
  pruning and peer expiry. Expiry spends it only where something is due: one
  unit for visiting a swarm and one for each endpoint checked. The next call
  continues where a budget ran out. A call can exceed its budget by about 200
  sessions. Scanning shards that have nothing due costs no budget but takes
  time. The return value counts expired endpoints.
- Announce replies never contain a peer past `peer_timeout_seconds`, however
  rarely you call `maintain`. Counts and quotas do include it until then.
- Use `tracker.now()` for typed requests and maintenance. It reads the same
  monotonic clock as the transport adapters. Mixing Unix time and monotonic
  time can retain peers indefinitely or expire them immediately.
- Stop accepting work, join callers and maintenance, then call `deinit()`
  exactly once. The allocator, I/O backend and resolver context must outlive
  all calls. Instances do not share connection tokens or peer state.

## Trusted typed API

| Operation | Contract |
| --- | --- |
| `register(hash, access, groups)` | Inserts or updates one registration. Access changes and private group changes evict live peers. A private swarm with a zero group mask admits nobody. |
| `replaceRegistrations(entries)` | Validates and publishes the full registered set, removing omitted registrations. Auto-created public swarms remain. Duplicate hashes reject the batch. A supplied completed count sets a floor. Publication locks all shards and belongs on the control path. |
| `announce(request, &result)` | Returns an optional transition from the locked mutation, including session sequence and completion metadata. Read compact peers only through the reported IPv4 and IPv6 lengths after success. |
| `scrape(hash, class)` | Returns aggregate counts or null for absent and unauthorized hashes. |
| `publicPage(&cursor, out, budget)` | Start with `PublicCursor{}`, a nonempty slice of `PublicEntry` and positive budget. Each call visits one shard. Continue until `cursor.done` even after empty pages. Concurrent changes can skip or repeat entries. |
| `counts()` | Reads independent atomic gauges across all swarms. Never expose these private-inclusive counts on a public route. |

The default store permits public auto-registration. For allowlisted operation
set `.auto_register_public = false`. In open mode, an omitted registration
can be auto-created publicly on a subsequent announce. Keep a `.denied`
entry to reserve a hash. Hashes and peer IDs are raw 20-byte values.

Typed calls accept trusted host decisions. Derive `request_class`,
`principal_limits`, visibility and quarantine from host policy. Always
supply the transport source. For private requests a nonzero principal ID
and overlapping membership mask are required. The host must authenticate,
rate-limit and enforce revocations before issuing typed calls. A transition
is an in-memory observation with no automatic durability guarantee.

## Host-managed transports

Use `zt.fromSocket(remote_address)` for the observed source. The adapters
canonicalize mapped IPv4 addresses and share the same prefix limiter. The
defaults allow 20 requests per second, burst 80, and 100,000 active prefix
buckets. Set `.rate = null` only if the host provides equivalent controls.

- `handleHttp(source, head, &http_buffer)` takes one complete HTTP GET
  request head up to 8192 bytes including the final blank line. Supply
  `zt.HttpBuffer`. Send the returned bencoded body with its exact length,
  including tracker failures: `unregistered torrent` or `not permitted` for a
  user the resolver accepted, and `request denied` for anyone else. Map `error.RateLimited` to HTTP 429,
  `error.InvalidPath` to 404, and malformed heads to 400. The adapter
  rejects full scrape. A host can implement a capped export via
  `publicPage`. Apply connection and read deadlines before dispatch.
- `handleUdp(source, packet, &udp_buffer)` accepts one complete datagram
  and a `zt.UdpBuffer`. Drop a null result silently. Send the returned
  bytes to the observed source endpoint. Connection IDs are bound to the
  canonical source address and keyed per instance. Route subsequent packets
  to the same tracker. UDP scrape is always public.
- Both adapters reject private access by default. To enable private HTTP,
  set `Options.resolver` and terminate TLS in the host. The resolver takes
  a context pointer, `.http` or `.udp`, and a borrowed token of 64 or 32
  lowercase hexadecimal characters. Return null for a length you do not issue.
  Return null for expired, revoked, unknown or wrong-channel tokens. Return
  `Identity` with a trusted principal and limits on success. Use a
  thread-safe, bounded in-memory lookup and never log raw request targets.
  The host must coordinate revocation with in-flight requests when it
  requires an immediate cutover. The callback runs before any store lock.
- Private UDP additionally requires `.allow_private_udp = true` and the
  BEP 41 URLData path `/<token>/announce` or `/announce/<token>`. Passkeys travel in plaintext. Use separate
  transport credentials and a trusted network for this mode.

For durable private accounting use the standalone service or build a
host-owned pipeline around typed calls. The wire convenience handlers return
only protocol bytes. They do not deliver accounting events or consult the
standalone server's administrator, ban, ratio or credential databases.
