# ZOpenTracker

ZOpenTracker is a small, high-throughput BitTorrent tracker written in Zig.
It is the implementation of the architecture in `../docs/design/`.

The current development baseline is Zig `0.17.0-dev.877+a3ae499dc`.
ZOpenTracker has native Windows and POSIX socket backends. Windows and WSL2
Linux have live integration coverage for dual-stack and IPv6-only TCP and UDP;
the same live-kernel matrix is wired into Linux CI.

```text
zig build check
zig build -Doptimize=ReleaseFast
zig build run -- check-config --config zopentracker.json
zig build run -- --config zopentracker.json
```

If Zig's default global cache is not writable, use the explicit workspace
cache instead of changing the shell environment:

```text
zig build --global-cache-dir ..\.zig-global-cache test
zig build --global-cache-dir ..\.zig-global-cache
```

On Windows, after building:

```powershell
zig build --global-cache-dir ..\.zig-global-cache windows-integration
```

The live suite covers dual-stack and IPv6-only TCP/UDP, connection bounds,
public full scrape, private HTTP and BEP 41 UDP, reload rollback/rotation,
trust-domain peer eviction, and graceful shutdown.

On a native Linux host:

```text
zig build posix-integration -Doptimize=ReleaseSafe
zig build posix-overload -Doptimize=ReleaseSafe
```

Those suites additionally exercise partial-startup unwind, immediate same-port
restart, SIGTERM, fixed TCP-worker slow headers, UDP saturation, live reload,
RSS bounds, recovery, and saturated graceful shutdown.

With Transmission 4.1.1 tools installed, the optional maintained-client test
is:

```text
python3 tests/transmission_interop.py \
  --executable zig-out/bin/zopentracker
```

It creates real torrents and proves native-IPv6 HTTP and BEP 15 UDP announces.

`udp.workers: 0` selects `min(logical CPUs, 8)`; explicit values from 1
through 64 remain available. The cap comes from the matched WSL2 scaling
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
- Dense family-specific peer arrays which upgrade to endpoint→index hash maps
  for constant-time mutation at large swarm sizes.
- Public/private/denied swarm policy and SHA-256-indexed opaque passkeys.
- Source-bound short-lived HMAC UDP connection IDs.
- Per-source IPv4 `/32` and IPv6 `/64` token-bucket limits.
- Monotonic peer expiry, checksummed counter snapshots, health, and
  Prometheus-format metrics.
- Fixed-buffer JSON service logs with no success event per announce.

## Private operation

Generate a random 256-bit passkey:

```text
zig build run -- generate-passkey
```

Store only the printed SHA-256 digest in the credential file. The raw passkey
is used in the client announce URLs:

```text
https://tracker.example/<64-character-passkey>/announce
https://tracker.example/<64-character-passkey>/scrape
udp://tracker.example:6969/<64-character-passkey>/announce
```

UDP private announce requires a client that sends BEP 41 URLData. Private UDP
scrape is intentionally unsupported because the standard scrape packet has no
credential channel.

The files in `examples/` demonstrate credential and torrent policy formats.
Their public example passkey is
`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`;
replace it before any real deployment.

## Operations

The admin listener defaults to `[::1]:9090`:

```text
GET /healthz
GET /metrics
POST /reload      (only when a policy file and reload_enabled are configured)
POST /shutdown    (only when shutdown_enabled is true)
```

The current release rejects non-loopback admin binds because an authenticated
remote control plane is not yet implemented.

`GET /metrics` is Prometheus text exposition. Its output is arranged as the
core tracker metrics first, followed by a visibly separated overall-statistics
section. Every numeric series has a plain-English heading describing the value
below it. Repetitive `# TYPE` metadata is intentionally omitted for a clearer
direct display; Prometheus still accepts and stores the numeric series.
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

Persistence stores swarm policy metadata and one aggregate completed counter,
not live peers or raw credentials. Writes use buffered streaming encoding,
incremental SHA-256, file synchronization, and atomic replacement.

The tracker process does not terminate TLS. For private operation, place it
behind a TLS reverse proxy that redacts the passkey path segment from logs.

## Benchmarking

The checksum-protected store benchmark is always built in ReleaseFast:

```text
zig build --global-cache-dir ..\.zig-global-cache bench-store -- --operations 5000000
zig build --global-cache-dir ..\.zig-global-cache bench-peer-set
zig build --global-cache-dir ..\.zig-global-cache bench-hot-swarm
zig build --global-cache-dir ..\.zig-global-cache windows-soak
```

Method and recorded results live in `bench/`. Store numbers do not substitute
for live data-plane measurements; matched C-vs-Zig UDP and HTTP throughput,
HTTP p99, memory, and overload results are recorded under `bench/results/`.
