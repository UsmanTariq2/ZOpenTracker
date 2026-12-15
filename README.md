# ZOpenTracker

ZOpenTracker is a BitTorrent tracker for public and authenticated private
swarms. Run it as a standalone service managed from a browser console and
authenticated HTTP API, embed the full service (managed in-process from Zig
or C, no WebUI) in another application, or embed only its in-memory tracker.

Start with the [documentation index](docs/README.md),
[architecture](docs/architecture.md) and
[implementation and release guide](docs/implementation.md).

| Goal | Entry point |
| --- | --- |
| Run a standalone service | [Getting started](docs/getting-started.md) and [administrator guide](docs/administrator-guide.md) |
| Manage it from a browser or HTTP client | [Web console and management API](docs/web-api.md) |
| Embed the full service (`-Dprofile=embedded`) | [Embedding guide](docs/embedding.md), [Zig host](examples/host.zig) and [C ABI](include/zopentracker.h) |
| Import a socket-free tracker | [Embedding guide](docs/embedding.md#core-module-socket-free-tracker) and [runnable example](examples/embedded.zig) |
| Understand binary size | [Binary size](docs/binary-size.md) |
| Evaluate performance | [Store measurements](docs/core-review.md) and [sampling implementation](docs/core-implementation.md) |

## Platform requirements

ZOpenTracker targets current platforms only; older versions are not
supported. So far the current code has run on Linux x86_64 only.
[CI](docs/ci.md#platform-requirements) describes how the other platforms are
to be tested, and [Testing](docs/testing.md#what-has-and-has-not-been-run)
lists what has not been run.

| Platform | Requirement | Release artifacts |
| --- | --- | --- |
| Linux x86_64, aarch64 | Kernel 7.3+ recommended (the target); 6.x is expected to work but is untested, see below. Standard build: glibc 2.38 and OpenSSL 4.0 (`libssl.so.4`), for example Fedora 45 | `standard` (OpenSSL 4, post-quantum TLS, HTTP/3), `minimal` (static), `embedded` |
| Linux riscv64 | Kernel 7.3+ recommended; 6.x untested, see below | `standard` and `minimal` (static, Mbed TLS), `embedded` |
| Windows x86_64, aarch64 | Windows 11 24H2 or Windows Server 2025 | `standard`, `minimal`, `embedded` (Mbed TLS) |
| macOS, FreeBSD, all 32-bit targets (x86, x32, armv7, x86 Windows) | Not supported; only 64-bit x86_64, aarch64 and riscv64 are | None |
| Toolchain | Zig 0.17.1 exactly; Bun 1.4.5 only to rebuild the WebUI bundle | |

Linux 7.3 is the target and recommended kernel, not a hard minimum; nothing
checks the kernel version. UDP uses `recvmmsg`/`sendmmsg` by default, which
needs no io_uring. The opt-in io_uring backend (`udp.io_backend = "uring"`)
probes the features it needs at start-up and refuses to start, with the
reason, when io_uring is missing or blocked (container seccomp profiles in
Docker or Kubernetes, `kernel.io_uring_disabled`). 6.x kernels are expected
to work but are not the support target and have not been tested.

## Build

Use Zig `0.17.1`. The standalone build includes the browser assets and
[vendored sources](THIRD_PARTY_NOTICES.md) for libmdbx 0.14.4, Mbed TLS 4.3.0
and TF-PSA-Crypto 1.3.0. The core-only `zopentracker-core` module uses Zig
without these C dependencies. Run `zig build example-embedded` to exercise
a typed announce and an HTTP scrape without starting a server.

```text
zig build check
zig build debug
zig build release-small
zig build release-fast
```

All three named profiles retain every tracker, storage, TLS, accounting, and
management feature. `release-small` minimizes the distributable size;
`release-fast` gives throughput equal priority; `debug` retains debug
information and, on Windows, installs its PDB. Outputs are organized as:

```text
zig-out/debug/<os>-<arch>/bin/
zig-out/release/release-small/<os>-<arch>/bin/
zig-out/release/release-fast/<os>-<arch>/bin/
```

Pass a target normally to build another platform, for example:

```text
zig build -Dtarget=x86_64-linux-gnu debug release-small release-fast
```

If the default compiler cache is unavailable, point `ZIG_GLOBAL_CACHE_DIR`
at a writable directory before running Zig.

Run the live suites on a native Linux or Windows host:

```text
zig build integration -Doptimize=safe
zig build integration-tls -Doptimize=safe
zig build integration-http3 -Doptimize=safe
zig build storage-fault -Doptimize=safe
zig build overload -Doptimize=safe
```

[Testing](docs/testing.md) lists what each suite covers, the external tools
some of them need, and how to select one test or UDP backend.

The suites cover dual-stack and IPv6-only TCP/UDP, TLS, authenticated
remote management, connection bounds, public full scrape, private HTTP and
BEP 41 UDP, reload rollback/rotation, trust-domain peer eviction, and graceful
shutdown.

They also exercise partial-startup unwind, immediate same-port
restart, SIGTERM, fixed TCP-worker slow headers, UDP saturation, live reload,
RSS bounds, recovery, and saturated graceful shutdown.

With the Transmission tools installed, the optional maintained-client test
is:

```text
zig build interop-transmission
```

It creates real torrents and checks native-IPv6 HTTP and BEP 15 UDP announces.
It has not been run against the current code.

`udp.workers: 0` selects `min(usable CPUs, 8)`; explicit values from 1
through 64 remain available. On Linux, workers share one socket and use
`recvmmsg`/`sendmmsg` in batches of 16 (4 on hosts with 1 or 2 CPUs) by
default; `udp.receive_batch_size` sets 1 to 16 explicitly.
[UDP architecture](docs/udp-architecture.md) has the measurements.
The worker cap comes from the matched WSL2 scaling
report in `bench/results/2026-07-26-wsl-udp-comparison.md`.

`network.tcp_workers: 0` selects
`min(logical CPUs, 8, network.max_connections)`; explicit values from 1
through 64 remain available. Workers are long-lived and share the one TCP
listener—ZOpenTracker never creates a task or thread per accepted connection.
The design correction and five-run comparison are recorded in
`bench/results/2026-07-26-wsl-http-comparison.md`.

The intended production surfaces are compact HTTP announce/scrape and BEP 15
UDP over a single AF_INET6 listener per protocol. Runtime mode selects
dual-stack (`IPV6_V6ONLY=0`) or IPv6-only (`IPV6_V6ONLY=1`). Public and
authenticated private swarms share the sharded in-memory store but are
isolated by immutable policy.

When public auto-registration is enabled, a caller who already knows an exact
hash can distinguish successful absent-hash registration from a
policy-reserved failure. Disable auto-registration when policy-membership
hiding is required. Neither mode exposes private peers or counts publicly.

## Implemented surfaces

- Compact HTTP/1.0 and HTTP/1.1 GET announce and multi-scrape.
- BEP 15 UDP connect, announce, and scrape.
- BEP 41 URLData parsing for canonical public `/announce` and authenticated
  private UDP announce.
- One AF_INET6 TCP socket and one AF_INET6 UDP socket:
  `IPV6_V6ONLY=0` in `dual_stack`, `=1` in `ipv6_only`.
- Immediate IPv4-mapped normalization with family-correct compact responses.
- Keyed power-of-two swarm shards.
- Separate process-wide and per-swarm peer insertion caps.
- Logical sessions with bounded IPv4 and IPv6 endpoints, a tag index for
  large swarms and compact peer sampling.
- Public/private/denied swarm policy and SHA-256-indexed opaque passkeys.
- Source-bound short-lived HMAC UDP connection IDs.
- Per-source IPv4 `/24` and IPv6 `/64` token-bucket limits.
- Monotonic peer expiry, authenticated health, and Prometheus-format metrics.
- Fixed-buffer JSON service logs with no success event per announce.

## Private operation

ZOpenTracker 0.2 uses native TLS for the TCP tracker listener by default. The
executable takes no arguments: the first start in a working directory creates
`tracker-data/` (configuration, durable store, a self-signed `localhost`
certificate and a one-time `initial-admin.token`) and later starts reuse it.

Replace the generated certificate and key with ones for your hostname before
serving remote clients. Plaintext private HTTP requires both
`tracker_tcp.transport = "plaintext"` and the corresponding
insecure-transport acknowledgement. UDP tracker traffic is
never encrypted by BEP 15; authenticated private UDP is disabled by default
and should be exposed only where its plaintext passkey is acceptable (for
example, inside a trusted VPN).

Issue HTTP and UDP tracker passkeys through the authenticated management API
or WebUI. Only digests are retained in the store; the one-time raw passkey is
used in the client announce URL:

```text
https://tracker.example/<64-character-passkey>/announce
https://tracker.example/<64-character-passkey>/scrape
udp://tracker.example:6969/<64-character-passkey>/announce
```

UDP private announce requires a client that sends BEP 41 URLData. Private UDP
scrape is intentionally unsupported because the standard scrape packet has no
credential channel.

The files in `examples/import-v1/` are fixtures for the legacy v1 policy
validator unit tests. They are not runtime policy or credential files.

## Operations

Open `http://[::1]:9090/admin/` with the default loopback management
configuration and enter the administrator token printed at initialization.
For remote operation, use the configured TLS management listener. The
public tracker port serves BitTorrent traffic. The [API guide](docs/web-api.md)
explains authentication, paging, writes, retries and the browser build.

Health, readiness, status, metrics, reload, and shutdown are authenticated
management resources under `/admin/v1/*`, available in the WebUI and to any
HTTP client that sends the administrator bearer token.

When the tracker starts in an interactive terminal, startup output uses
descriptive UTF-8 text and a final success block emitted only after
listeners, workers, management, and readiness have initialized. When
standard error is redirected, startup and runtime logs remain bounded JSON for
service managers and log collectors.

The local management transport is restricted to the loopback admin listener.
The optional remote management transport is a separate TLS-only AF_INET6
listener in dual-stack or IPv6-only mode. Local and remote administration use
the same authenticated dispatcher and resources; enabling remote management
therefore makes health and metrics remotely available to authorized
administrators as part of that management API. Legacy unauthenticated
`/healthz` and `/metrics` routes are not published.

The metrics output is Prometheus text exposition arranged as core tracker
metrics first, followed by a visibly separated overall-statistics section.
Every numeric series has a plain-English heading describing the value below
it. Repetitive `# TYPE` metadata is intentionally omitted for a clearer direct
display; Prometheus still accepts and stores the numeric series.
The statistics section reports:

- version, uptime, and worker counts;
- HTTP action detail plus the last completed HTTP/UDP announce rate;
- seed, leecher, and active full-scrape gauges;
- configured swarm, peer, per-swarm, connection, and full-scrape maxima.

Enhanced names use direct forms such as `zopentracker_uptime_seconds`,
`zopentracker_max_peers`, and `zopentracker_http_announces_per_second`.
The canonical uptime remains numeric seconds for Prometheus calculations, with
an adjacent display comment such as `# Uptime: 426d 3h 12m 9s` for people
reading the endpoint directly.
For longer rate windows, derive rates from the counters, for example
`rate(zopentracker_http_announces_total[5m])`. Labels are limited to fixed
version metadata; torrent hashes, passkeys, peer IDs, and addresses are never
published. There is intentionally no `/stats` route or tracker HTML page.
`/metrics` and `/healthz` return 404 on the public tracker listener.

Durable control and accounting state is stored in libmdbx (see
[Storage](docs/storage.md)) while live peers remain in memory. Databases
from earlier SQLite builds must be re-initialised. Version 1 runtime
configuration and snapshot persistence are not supported.

## Benchmarking

The checksum-protected store benchmark is always built in ReleaseFast:

```text
zig build bench-store -- --operations 5000000
zig build bench-peer-set
zig build bench-hot-swarm
zig build bench-sparse-family
zig build overload
```

Method and recorded results live in `bench/`. Store numbers do not substitute
for live data-plane measurements; matched C-vs-Zig UDP and HTTP throughput,
HTTP p99, memory, and overload results are recorded under `bench/results/`.
