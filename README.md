# ZOpenTracker

ZOpenTracker is a modern, lightweight BitTorrent tracker written in Zig. It
tells the clients sharing a torrent how to find each other, and it can keep
accounts and ratios for private communities.

**Modern** means current protocols and simple management. Clients can announce
over UDP or HTTPS with TLS 1.3, on IPv4 and IPv6, for v1, v2 and hybrid
torrents. Linux builds that use the system's OpenSSL 4 add HTTP/3, with HTTPS
as the fallback, and post-quantum key exchange. On Linux, UDP packets are
handled in batches. You manage users, torrents and rules from a browser
console or a JSON API.

**Lightweight** means there is little to install and run. The tracker is one
program of about 3 MB, console included, or 1.9 MB when built for size. Users,
torrents and accounting live in a local file, so you don't need a database
server. Idle, it uses 19 to 27 MB of memory with default settings on Linux,
depending on the build. One of the downloads for Linux is fully static and has no
system dependencies.

It is made for:

- **Public trackers**, open to any torrent or limited to the ones you register.
- **Private communities** that need user accounts, passkeys and ratio rules.
- **Programs that embed a tracker**: the full service from Zig or C, or just
  the in-memory core from Zig.

| Key numbers | |
| --- | --- |
| **Estimated capacity** | 20 million peers on one server in about 7.4 GB of RAM, or 1 million users with 20 torrents each. Large public trackers need [one setting raised](#how-many-users-can-it-handle) |
| **UDP speed** | 2.09 million announces per second with 8 workers on an 8-core desktop, over loopback, without peer lists in the replies |
| **Memory** | Up to 370 bytes per peer, measured with 1 million peers in 100,000 swarms, idle memory included |

[Quick start](#quick-start) ·
[How the numbers were obtained](#performance) ·
[Embedding](#embedding) ·
[Documentation](docs/README.md)

## Features

**Tracker**

- HTTP and HTTPS announce and multi-torrent scrape, with compact peer lists.
- UDP announce and scrape (BEP 15), with authenticated private announces for
  clients that support BEP 41.
- IPv4 and IPv6 on one socket, or IPv6 only.
- Rate limits for each source network, and caps on swarms, peers and
  connections.
- For company and home networks: found by name over IPv6 (mDNS), peers on the
  same network first, and a one-step setup. See
  [local networks](docs/local-networks.md).

**Encryption**

- TLS 1.2 and 1.3. Renewed certificates are used without a restart.
- X25519MLKEM768 is the post-quantum key exchange in builds with the system's
  OpenSSL. Portable builds use Mbed TLS: no HTTP/3, and classical key exchange
  only.
- UDP tracker traffic is never encrypted. That is how the protocol works.

**Private tracking**

- A separate passkey for each user, with rotation, expiry and revocation.
- Upload, download and seed-time accounting, written durably to disk.
- Groups, ratio rules, hit-and-run rules, bonus points, bans, client rules
  and limits for each user.

**Operation**

- An audit log of administrator actions.
- Prometheus-compatible metrics, health and readiness checks.
- Storage in [libmdbx](docs/storage.md), compiled into the program.

## Quick start

**Download** a build from the
[latest release](https://github.com/UsmanTariq2/ZOpenTracker/releases/latest),
unpack it and run `bin/zopentracker`. The release notes say which file suits
your system; the `linux-musl-standard` files run on most Linux distributions.

**Or build it yourself** with [Zig](https://ziglang.org/download/) 0.17.1.
These commands are for Linux x86_64:

```sh
git clone https://github.com/UsmanTariq2/ZOpenTracker.git
cd ZOpenTracker
zig build release-fast

mkdir run && cd run
../zig-out/release/release-fast/linux-x86_64/bin/zopentracker
```

Without arguments, the program runs the tracker; `--help` lists its few commands,
such as `backup`. The first start creates `tracker-data/` in the current
directory:

| File | Purpose |
| --- | --- |
| `initial-admin.token` | The first administrator token. Save it somewhere safe, then delete the file |
| `zopentracker.json` | Configuration |
| `zopentracker.db` | Users, torrents and accounting |
| `tls/` | A self-signed certificate for `localhost` |

**Open the console** at `http://[::1]:9090/admin/` on the same machine and
paste the token. The same token works with the API:

```sh
TOKEN=$(cat tracker-data/initial-admin.token)
curl -g -H "Authorization: Bearer $TOKEN" 'http://[::1]:9090/admin/v1/status'
```

**Go public.** A new installation listens on `::1` only and accepts only
torrents you register. To run an open tracker, stop it with Ctrl+C and change
these values in `tracker-data/zopentracker.json`:

```json
"network": {"mode": "dual_stack", "bind": "::"},
"tracker": {"auto_register_public": true},
```

Replace the files in `tracker-data/tls/` with a certificate for your host
name, open TCP and UDP port 6969 (and UDP 6970 for HTTP/3), and start it
again. Keep port 9090 private.

**Announce URLs:**

```text
https://tracker.example.com:6969/announce
udp://tracker.example.com:6969/announce
https://tracker.example.com:6969/<passkey>/announce      private torrents
```

[Getting started](docs/getting-started.md) continues with private torrents,
certificates and remote administration.

## Performance

All figures are from one desktop machine: AMD Ryzen 7 9700X (8 cores, 16
threads), 30 GiB of RAM, Linux 7.3, Zig 0.17.1. Except for the two store figures,
they come from builds like the release downloads, which run on any CPU of their
type and keep extra safety checks on.

**UDP announces, end to end over loopback**, default I/O settings, median of
five runs:

| UDP workers | 1 | 2 | 4 | 8 |
| --- | ---: | ---: | ---: | ---: |
| Announces per second | 804,000 | 1,201,000 | 1,998,000 | 2,092,000 |

**Individual parts:**

| What | Result |
| --- | ---: |
| UDP, 8 workers, with 1 million peers already in memory | 2.02 million announces/s |
| Peer store alone, no network, 4,096 swarms, 16 workers | 21.8 million announces/s |
| Peer store alone, no network, every request on one 65,536-peer swarm | 1.2 million announces/s |
| Private accounting alone, saved to disk, 100,000 sessions of 5,000 users on 10,000 torrents | 393,000 announces/s |
| The same with 500,000 sessions of 25,000 users on 50,000 torrents | 206,000 announces/s |
| The same with 2,000,000 sessions of 100,000 users on 200,000 torrents | 104,000 announces/s |

Why it is fast:

- **No database on the announce path.** Peers and access rules are in memory.
  Private accounting is queued, added up in memory and written every 5 seconds by
  separate threads.
- **Swarms are sharded.** Announces for different torrents rarely wait for
  each other.
- **UDP is batched.** On Linux, one system call can receive or send up to 16
  packets.

**Read these limits with the numbers.** They are loopback results, not
production throughput:

- No real network card was used. Packet rate or bandwidth on a real link may
  run out first.
- The load generator ran on the same CPU as the tracker, with rate limits off.
- The UDP replies carried swarm counts but no peer addresses, because the clients
  asked for none. Real replies are larger and cost more. The store figures
  do include picking up to 50 peers.
- Each test client reused its connection ID. A real client usually needs an
  extra connect round trip for each announce.
- The two store figures come from a build for speed and predate later changes.
- TLS and private accounting add work. HTTPS and HTTP/3 announce rates have
  not been measured on this machine.
- The accounting figures depend on the drive: a WD Blue SN5000 NVMe drive with
  btrfs, shared with other work. They are medians of five runs, which differed by
  up to a factor of two. Every session announced once per commit, and every
  commit is flushed to the drive.

Sources: [UDP, memory and size](bench/results/2026-12-24-published-build.md),
[store](docs/core-implementation.md#small-swarms-and-memory),
[single swarm](docs/core-review.md#evidence-before-the-sparse-family-change),
[accounting](docs/storage-partitions.md#what-it-is-good-for).
[bench/README.md](bench/README.md) explains how to run them yourself.

## How many users can it handle?

**About 20 million peers per server, by estimate.** The largest population
actually held in a test was 1 million peers. The rest is arithmetic.

A *peer* is one client on one torrent, so a user seeding 20 torrents counts
as 20 peers. For 20 million peers:

| Torrents per user | Users |
| ---: | ---: |
| 1 | 20 million |
| 5 | 4 million |
| 20 | 1 million |
| 100 | 200,000 |

A client that announces over both IPv4 and IPv6 can count twice towards the
limit.

Two limits matter, and the lower one wins:

| Limit | Calculation | Result |
| --- | --- | ---: |
| **Peers in memory** | Default `max_peers`; 20 million × 370 bytes = 7.4 GB | **20 million** |
| Announce rate, default UDP connect ceiling | 100,000 connects/s × 1,800 s between announces | 180 million |

**Private trackers have a third limit**, because every private announce is saved
to disk. The largest private population tested is 2 million sessions. At the default
interval they send about 1,100 announces per second, and the test drive saved
104,000. Plan 0.5 GB of memory plus 1.25 GB for each million sessions
([details](docs/administrator-guide.md#14-performance-and-capacity)).

Otherwise the peer limit applies long before the announce rate does. At the default
30-minute interval, 20 million peers send only about 11,000 announces per
second, under 1% of the loopback rate. With 50 IPv4 peers in each reply, that
is an estimated 35 Mbit/s of outgoing traffic.

Before you plan for that scale:

- **RAM:** 7.4 GB is the tracker alone, and a cautious figure: the 370 bytes include
  the memory of the idle tracker, which does not grow with the peers. Leave room for growth, connections and
  the operating system; 16 GB is a sensible starting point. Memory per peer
  rises when most swarms have only one or two peers.
- **Many networks:** the rate limiter is on by default. It remembers at most
  100,000 source networks (IPv4 /24 or IPv6 /64) and gives new ones
  a shared, coarser limit when it is full. A large public tracker should raise
  `rate_limits.max_prefixes` to reach these numbers. Idle networks are dropped after 10 minutes, plus a few
  minutes for the clean-up, however large the table is.
- **Above 20 million:** raise `max_peers` and `max_sessions`, and `max_swarms`
  (default 2 million) if needed, and test first. Clean-up keeps up by itself:
  a client that vanishes without saying goodbye is removed about 30 seconds
  after its timeout, and is never handed to other clients past it.
- **One server only:** there is no clustering. Two instances do not share
  peers.

The [administrator guide](docs/administrator-guide.md#14-performance-and-capacity)
has the details.

## Builds

| Command | Result |
| --- | --- |
| `zig build release-fast` | Built for speed |
| `zig build release-small` | Built for size, same features |
| `zig build debug` | With debug information |
| `zig build -Doptimize=small -Dwebui=false` | No browser console; the API stays |
| `zig build -Dprofile=embedded` | Static library and C header |

A native Linux build uses the system's OpenSSL if `pkg-config` finds version
4.0 or newer. That turns on HTTP/3 and post-quantum TLS, and the program then
needs OpenSSL 4 at run time. Otherwise the build uses the bundled Mbed TLS.
To choose it yourself, add `-Dtls-backend=mbedtls -Dhttp3=false`.

A native build is tuned for the CPU it is built on. If you will run it on a
different machine, add `-Dcpu=baseline`.

On x86_64 Linux, `release-small` gives 1.90 MB, with system OpenSSL (not
counted) or fully static with Mbed TLS.
[Binary size](docs/binary-size.md) breaks this down.

## Platform requirements

| Platform | TLS and HTTP/3 | Status |
| --- | --- | --- |
| Linux x86_64 | OpenSSL 4 with HTTP/3, or Mbed TLS | Developed, tested and measured here |
| Linux aarch64 | OpenSSL 4 with HTTP/3, or Mbed TLS | Automated tests pass with OpenSSL 4 |
| Linux riscv64 | Mbed TLS, no HTTP/3 | Build target |
| Windows x86_64 | Mbed TLS, no HTTP/3 | Automated tests pass on Server 2025. Needs Windows 11 24H2 or Server 2025 |
| Windows aarch64 | Mbed TLS, no HTTP/3 | Build target |
| macOS, FreeBSD, 32-bit systems | – | Not supported |

"Build target" means the project builds for that platform. Test it yourself
before relying on it.

**IPv6 must be enabled**, also to serve only IPv4 clients: the tracker listens on
IPv6 sockets that accept both. An internet connection with IPv6 is not needed.
Some containers have no IPv6; the tracker then stops with a message
that says so. The [administrator guide](docs/administrator-guide.md) shows how to
switch it on, next to a systemd unit and a container file.

Linux 7.3 is the kernel used for development. Version 6.x is expected to work
but has not been tested. The default settings do not use io_uring.

## Embedding

There are two ways to embed ZOpenTracker:

- **Full service** (`zopentracker-embedded` or `libzopentracker.a`): the
  listeners, storage and accounting, managed by function calls from Zig or C.
- **Core only** (`zopentracker-core`): an in-memory tracker with no sockets,
  threads, files or C dependencies. Your program supplies those.

This is the full service in Zig, shortened from
[examples/host.zig](examples/host.zig):

```zig
const zt = @import("zopentracker");

// Once: create the data directory and keep the administrator token.
var token = try zt.host.initialize(io, allocator, "tracker-data", "operator", 6969);

var host = zt.host.Host.init(io);
var service = try io.concurrent(zt.host.Host.run, .{ &host, allocator, "tracker-data/zopentracker.json" });
try host.waitReady(.fromSeconds(10));

var created = try host.manage(allocator, .{
    .method = .POST,
    .path = "users",
    .token = &token,
    .idempotency_key = "example-user",
    .body = "{\"name\":\"alice\"}",
});
defer created.deinit(allocator);

host.stop();
try service.await(io);
```

Run the complete examples with `zig build example-host` and
`zig build example-embedded`. C programs use
[include/zopentracker.h](include/zopentracker.h). The
[embedding guide](docs/embedding.md) covers setup, threads and lifetimes.

## Documentation

| To | Read |
| --- | --- |
| Install and configure it | [Getting started](docs/getting-started.md) |
| Run it in production | [Administrator guide](docs/administrator-guide.md) |
| Automate it | [Management API](docs/web-api.md) and [administrator features](docs/administrator-features.md) |
| See what client users get | [User features](docs/user-features.md) |
| Understand the design | [Architecture](docs/architecture.md), [UDP](docs/udp-architecture.md), [TLS and HTTP/3](docs/transport.md), [storage](docs/storage.md) |
| Work on the code | [Implementation guide](docs/implementation.md) and [testing](docs/testing.md) |

## Status and limits

- The current version is 0.4.0. Until 1.0, minor versions may contain breaking
  changes. See the [changelog](CHANGELOG.md).
- Databases from older SQLite builds are refused and cannot be imported. Start
  with a new data directory.
- Live peers are not saved. After a restart, clients reappear as they
  announce again.
- It runs on one server, with no replication.
- HTTP/3 allows 64 connections at a time by default
  (`http3.max_connections`, up to 256).
- It has not been tested with real network cards, in Docker or Kubernetes, or
  against Transmission.

## License

ZOpenTracker is released under the [MIT License](LICENSE). The third-party code
bundled with it keeps its own licenses, which are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The downloads contain the
license texts in `licenses/`.
