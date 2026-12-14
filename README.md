# ZOpenTracker

ZOpenTracker is a BitTorrent tracker for public and authenticated private
swarms. Run it as a standalone service with a CLI and browser console, or
embed its in-memory tracker in another Zig application.

Start with the [documentation index](docs/README.md),
[architecture](docs/architecture.md) and
[implementation and release guide](docs/implementation.md).

| Goal | Entry point |
| --- | --- |
| Run a standalone service | [Getting started](docs/getting-started.md) and [administrator guide](docs/administrator-guide.md) |
| Manage it from a browser or HTTP client | [Web console and management API](docs/web-api.md) |
| Import a socket-free tracker | [Embedding guide](docs/embedding.md) and [runnable example](examples/embedded.zig) |
| Evaluate performance | [Store measurements](docs/core-review.md) and [sampling implementation](docs/core-implementation.md) |

## Build

Use Zig `0.17.1`. The standalone build includes the browser assets and
[vendored sources](THIRD_PARTY_NOTICES.md) for SQLite 3.55.0, Mbed TLS 4.3.0
and TF-PSA-Crypto 1.3.0. The core-only `zopentracker-core` module uses Zig
without these C dependencies. Run `zig build example-embedded` to exercise
a typed announce and an HTTP scrape without starting a server.

```text
zig build check
zig build debug
zig build release-small
zig build release-fast
```

All three named profiles retain every tracker, SQLite, TLS, accounting, and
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

On native Windows, run the integration and storage recovery suites.

```powershell
zig build windows-integration
zig build windows-storage-fault
```

The live suite covers dual-stack and IPv6-only TCP/UDP, TLS, authenticated
remote management, connection bounds, public full scrape, private HTTP and
BEP 41 UDP, reload rollback/rotation, trust-domain peer eviction, and graceful
shutdown.

On a native Linux host:

```text
zig build posix-integration -Doptimize=safe
zig build posix-tls -Doptimize=safe
zig build posix-storage-fault -Doptimize=safe
zig build posix-overload -Doptimize=safe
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
through 64 remain available. Linux can opt into batched reception with
`udp.receive_batch_size` from 1 to 16. The default is 1 on every platform.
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

ZOpenTracker 0.2 uses native TLS for the TCP tracker listener by default. Initialize
a data directory and first administrator with:

```text
zopentracker init --data-dir <path> --admin-name <name>
```

Install the configured certificate and private key before serving. Plaintext
private HTTP requires both the explicit `--plaintext` initialization mode and
the corresponding insecure-transport acknowledgement. UDP tracker traffic is
never encrypted by BEP 15; authenticated private UDP is disabled by default
and should be exposed only where its plaintext passkey is acceptable (for
example, inside a trusted VPN).

Issue HTTP and UDP tracker passkeys through authenticated user-management
commands. Only digests are retained in SQLite; the one-time raw passkey is
used in the client announce URL:

```text
https://tracker.example/<64-character-passkey>/announce
https://tracker.example/<64-character-passkey>/scrape
udp://tracker.example:6969/<64-character-passkey>/announce
```

UDP private announce requires a client that sends BEP 41 URLData. Private UDP
scrape is intentionally unsupported because the standard scrape packet has no
credential channel.

The files in `examples/import-v1/` are migration-validator fixtures only. They
are not runtime policy or credential files.

## Operations

Open `http://[::1]:9090/admin/` with the default loopback management
configuration and enter the administrator token printed at initialization.
For remote operation, use the configured TLS management listener. The
public tracker port serves BitTorrent traffic. The [API guide](docs/web-api.md)
explains authentication, paging, writes, retries and the browser build.

Health, readiness, status, metrics, reload, and shutdown are authenticated
management resources under `/admin/v1/*`. The CLI exposes them as:

```text
zopentracker health
zopentracker ready
zopentracker status
zopentracker metrics
zopentracker reload
zopentracker shutdown
zopentracker console
```

Ordinary management commands render readable fields and lists. Pass `--json`
for stable machine-readable API output, `--plain` for uncolored human output,
or `--color auto|always|never` to control terminal color.

`zopentracker console` opens a persistent menu over the same management API.
It provides dashboard and resource navigation plus initial user/group
mutations without bypassing authentication, idempotency, or audit.

Management profiles default to AppData on Windows and the XDG configuration
location on Linux. `--profile-dir <absolute-path>` stores and loads credentials
from an explicitly selected directory instead; no new environment variable is
required.

When the tracker starts in an interactive terminal, startup output uses
descriptive UTF-8 text, semantic color, and a final success block emitted only
after listeners, workers, management, and readiness have initialized. When
standard error is redirected, startup and runtime logs remain bounded JSON for
service managers and log collectors. Pass `--plain` to force uncolored human
text or `--json` to force structured output.

UTF-8 and terminal color are separate capabilities. UTF-8 encodes symbols and
text such as `✓`, `⚠`, and box-drawing characters. Color uses ANSI/VT SGR
control sequences; ZOpenTracker uses modern 24-bit RGB colors when color is
enabled. PowerShell 7 hosted in Windows Terminal and common modern Unix
terminal emulators support this presentation. `--no-color` removes color
without removing UTF-8 text. On Windows, ZOpenTracker configures its attached
native console for UTF-8 rather than relying on the console code page inherited
from PowerShell.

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

Durable control and accounting state is stored in SQLite while live peers
remain in memory. Version 1 runtime configuration and snapshot persistence are
not supported.

## Benchmarking

The checksum-protected store benchmark is always built in ReleaseFast:

```text
zig build bench-store -- --operations 5000000
zig build bench-peer-set
zig build bench-hot-swarm
zig build bench-sparse-family
zig build windows-soak
```

Method and recorded results live in `bench/`. Store numbers do not substitute
for live data-plane measurements; matched C-vs-Zig UDP and HTTP throughput,
HTTP p99, memory, and overload results are recorded under `bench/results/`.
