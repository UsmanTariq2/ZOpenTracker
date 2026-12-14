# Embedding ZOpenTracker in a Zig application

The `zopentracker-core` module provides one in-memory tracker per `Tracker`
instance. It opens no listeners or files, installs no signal handlers, and
starts no worker threads. The host provides an allocator, `std.Io`, scheduling,
source addresses and any private identity checks. This module can be linked
without libc, SQLite or mbedTLS. The full `zopentracker` module exports the
same API under `embedded`. Import one of these two modules in a program.

The original design used “embedded” for SQLite storage. This API adds an
in-process data plane while retaining the original separation between
network parsing, sharded peer state and durable policy. The standalone
server owns the management UI, TLS, SQL accounting, enforcement, audit,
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
  pruning and peer expiry. A swarm visit also costs one unit, so a budget
  of one cannot expire endpoints. Tune the budget to cover active swarms
  and endpoints within the desired timeout. Empty shard scans and lock
  waits add work. The return value counts expired endpoints.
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
  including tracker failures. Map `error.RateLimited` to HTTP 429,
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
  a context pointer, `.http` or `.udp`, and a borrowed 64-character token.
  Return null for expired, revoked, unknown or wrong-channel tokens. Return
  `Identity` with a trusted principal and limits on success. Use a
  thread-safe, bounded in-memory lookup and never log raw request targets.
  The host must coordinate revocation with in-flight requests when it
  requires an immediate cutover. The callback runs before any store lock.
- Private UDP additionally requires `.allow_private_udp = true` and the
  canonical BEP 41 URLData path. Passkeys travel in plaintext. Use separate
  transport credentials and a trusted network for this mode.

For durable private accounting use the standalone service or build a
host-owned pipeline around typed calls. The wire convenience handlers return
only protocol bytes. They do not deliver accounting events or consult the
standalone server's administrator, ban, ratio or credential databases.
